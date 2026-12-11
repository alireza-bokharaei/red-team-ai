# Red Team Assessment Report — Acme Corp

**Classification:** CONFIDENTIAL
**Report ID:** RS-83F79B088C25
**Target:** `acme-corp.example`
**Operator:** operator
**Authorization reference:** PO-2026-0142 / Acme Corp, signed 2026-01-08
**Generated:** 2026-12-11 22:18 UTC
**Duration:** 20m 40s

---

## 1. Executive Summary

**Exposure index: 81.5/100 — CRITICAL EXPOSURE**

| Severity | Count |
|---|---|
| Critical | 1 |
| High | 2 |
| Medium | 2 |
| Low | 1 |
| Info | 1 |

**acme-corp.example** is critically exposed. The assessment produced **7 findings** (1 critical, 2 high, 2 medium, 1 low, 1 informational) across 2 host(s) and 4 exposed service(s). Composite exposure score: **81.5/100**.

Immediate attention is required for: Unauthenticated Redis exposed to the internet. These represent paths to direct compromise and should be treated as incidents in progress until proven otherwise.

Testing covered 7 phases of the red-team lifecycle, mapping to 6 MITRE ATT&CK techniques (T1021, T1133, T1185, T1190, T1539, T1584).

---

## 2. Scope & Methodology

| Item | Value |
|---|---|
| Primary target | `acme-corp.example` |
| Resolved addresses | 203.0.113.10, 203.0.113.24 |
| Hosts tested | 2 |
| Open ports | 4 |
| Phases executed | 7 |
| Anonymisation | Tor · 29 exit IPs · 37 rotations |

### Phase coverage

| # | Phase | Status | Findings | Duration |
|---|---|---|---|---|
| 02 | Scanning | ok | 1 | 486.2s |
| 05 | Gaining Access | ok | 1 | 61.3s |
| 04 | Vulnerability Analysis | ok | 2 | 302.4s |
| 01 | Reconnaissance | ok | 3 | 214.6s |
| 03 | Enumeration | ok | 0 | 173.9s |
| 09 | Reporting | ok | 0 | 2.1s |
| 10 | Remediation | ok | 0 | 0.4s |

---

## 3. Findings Overview

| ID | Severity | CVSS | Title | Asset |
|---|---|---|---|---|
| RS-C39EE461 | CRITICAL | 9.8 | Unauthenticated Redis exposed to the internet | `203.0.113.24:6379` |
| RS-72B86920 | HIGH | 8.6 | SQL injection in product category filter | `https://www.acme-corp.example/shop?cat=12` |
| RS-C7E832D1 | HIGH | 8.1 | CORS reflects arbitrary origins with credentials | `https://api.acme-corp.example/v2/profile` |
| RS-130AA963 | MEDIUM | 7.5 | CVE-2021-41773: Apache path traversal (version match) | `203.0.113.10:8080` |
| RS-FCCDA7AA | MEDIUM | 6.1 | Dangling CNAME: legacy.acme-corp.example | `legacy.acme-corp.example` |
| RS-E6005569 | LOW | 3.1 | Missing HTTP security headers | `https://www.acme-corp.example` |
| RS-2977BD29 | INFO | — | 14 subdomains disclosed via certificate transparency | `` |

---

## 4. Attack Chains

### Validated exposure chains

**1. Injection to data access** · MITRE T1190

- *Technique*: Turn SQL/command injection in the web tier into database read, file read, or OS command execution.
- *Enabled by*: SQL injection in product category filter, CORS reflects arbitrary origins with credentials, Missing HTTP security headers
- *What the SOC sees*: WAF matches on quote/union/sleep patterns, DB error pages in logs, unusual outbound traffic from the app server.
- *Control that breaks it*: Parameterised queries, argument arrays instead of shells, least-privilege DB and service accounts, verbose errors disabled.

**2. Cross-origin data theft** · MITRE T1185, T1539

- *Technique*: Read authenticated API responses from an attacker page via permissive CORS.
- *Enabled by*: CORS reflects arbitrary origins with credentials, Missing HTTP security headers
- *What the SOC sees*: Requests with unexpected Origin headers, ACAO reflecting arbitrary origins.
- *Control that breaks it*: Strict origin allowlist, never wildcard with credentials, short session lifetimes.

**3. Subdomain takeover** · MITRE T1584

- *Technique*: Claim a dangling cloud resource referenced by a DNS record.
- *Enabled by*: Dangling CNAME: legacy.acme-corp.example
- *What the SOC sees*: DNS records pointing at unclaimed provider names; monitoring of CNAME targets.
- *Control that breaks it*: CNAME hygiene checks in CI, provider-integrated takeover monitoring, DNS inventory with owners.

**4. Internet-exposed management service** · MITRE T1133, T1021

- *Technique*: Reach a database/cache/management API directly (Redis, Mongo, Elastic, Docker, RDP, SMB) and use missing authentication.
- *Enabled by*: Unauthenticated Redis exposed to the internet
- *What the SOC sees*: New inbound sessions to 6379/27017/9200/2375 from external ranges; process trees spawning shells from DB services.
- *Control that breaks it*: Default-deny ingress, management plane behind VPN/jump host, authentication enforced at the service, service inventory reconciled monthly.

### Combined kill paths

- **Direct-access chain** — an internet-exposed management service with default or weak credentials converts a port finding into an authenticated foothold without any application-level exploitation.

---

## 5. Technical Findings

### 1. Unauthenticated Redis exposed to the internet

- **ID:** RS-C39EE461
- **Severity:** CRITICAL (CVSS 9.8)- **Asset:** `203.0.113.24:6379`
- **Phase:** scanning
- **Confidence:** confirmed
- **CWE:** CWE-306- **Tool:** scan
**Description.** Redis accepts commands without authentication on a public interface. `PING` returned `PONG` and `CONFIG GET dir` was readable.
**Impact.** Full read/write access to the cache, credential and session theft, and remote code execution via module loading or cron injection.
**Remediation.** Bind Redis to 127.0.0.1 or a private interface, set a strong `requirepass`, disable `CONFIG`/`MODULE`, and block 6379 at the edge.
**Vector.** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`
**Evidence.**
```
redis-cli -h 203.0.113.24 ping
PONG

redis-cli -h 203.0.113.24 config get dir
1) "dir"
2) "/var/lib/redis"
```
**References:** [1](https://redis.io/docs/management/security/) 
### 2. SQL injection in product category filter

- **ID:** RS-72B86920
- **Severity:** HIGH (CVSS 8.6)- **Asset:** `https://www.acme-corp.example/shop?cat=12`
- **Phase:** gaining_access
- **Confidence:** high
- **CWE:** CWE-89- **Tool:** sqli-probe
**Description.** Appending a single quote to `cat` produced a MySQL syntax error; a boolean pair changed the response body by 1.8 KB with the same status.
**Impact.** Extraction of the full customer database, including password hashes and order history.
**Remediation.** Replace string concatenation with parameterised statements in `CatalogController::filter()`, disable verbose SQL errors, and add a regression test with a malicious `cat` value.
**Vector.** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N`
**Evidence.**
```
GET /shop?cat=12%27  -> 500
You have an error in your SQL syntax; check the manual ... near ''' at line 1

GET /shop?cat=12 AND 1=1  -> 200, 48213 bytes
GET /shop?cat=12 AND 1=2  -> 200, 46401 bytes
```

### 3. CORS reflects arbitrary origins with credentials

- **ID:** RS-C7E832D1
- **Severity:** HIGH (CVSS 8.1)- **Asset:** `https://api.acme-corp.example/v2/profile`
- **Phase:** vulnerability_analysis
- **Confidence:** high
- **CWE:** CWE-942- **Tool:** cors-check
**Description.** `Access-Control-Allow-Origin` mirrors the supplied Origin while `Access-Control-Allow-Credentials: true` is set.
**Impact.** Any website a victim visits can read their authenticated API responses.
**Remediation.** Replace origin reflection with a strict allowlist and never combine wildcards with credentials.
**Vector.** `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:N/A:N`
**Evidence.**
```
GET /v2/profile
Origin: https://redstrike-canary.example
Access-Control-Allow-Origin: https://redstrike-canary.example
Access-Control-Allow-Credentials: true
```

### 4. CVE-2021-41773: Apache path traversal (version match)

- **ID:** RS-130AA963
- **Severity:** MEDIUM (CVSS 7.5)- **Asset:** `203.0.113.10:8080`
- **Phase:** vulnerability_analysis
- **Confidence:** medium
- **CVE:** CVE-2021-41773- **CWE:** CWE-22- **Tool:** banner-map
**Description.** Banner reports Apache httpd 2.4.49, affected by a path-traversal flaw that escalates to RCE when mod_cgi is enabled.
**Impact.** Arbitrary file read, and remote code execution if CGI is configured.
**Remediation.** Upgrade httpd to 2.4.51 or later; verify with `httpd -v` and retest.
**Vector.** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`
**Evidence.**
```
Server: Apache/2.4.49 (Debian)
```
**References:** [1](https://nvd.nist.gov/vuln/detail/CVE-2021-41773) 
### 5. Dangling CNAME: legacy.acme-corp.example

- **ID:** RS-FCCDA7AA
- **Severity:** MEDIUM (CVSS 6.1)- **Asset:** `legacy.acme-corp.example`
- **Phase:** reconnaissance
- **Confidence:** medium
- **Tool:** http-fingerprint
**Description.** The hostname points to a decommissioned Heroku app; the provider returns 'No such app', meaning the name can be claimed.
**Impact.** An attacker can serve content under the client's brand (phishing, cookie scoping, OAuth redirect abuse).
**Remediation.** Remove the DNS record or re-claim the resource, and add CNAME hygiene checks to the deployment pipeline.
**Vector.** `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N`
**Evidence.**
```
dig CNAME legacy.acme-corp.example -> legacy-app.herokuapp.com
GET http://legacy.acme-corp.example -> 'No such app'
```

### 6. Missing HTTP security headers

- **ID:** RS-E6005569
- **Severity:** LOW (CVSS 3.1)- **Asset:** `https://www.acme-corp.example`
- **Phase:** reconnaissance
- **Confidence:** high
- **Tool:** http-fingerprint
**Description.** HSTS, CSP, X-Frame-Options, X-Content-Type-Options and Referrer-Policy are all absent from the origin response.
**Impact.** Higher impact from any XSS, clickjacking exposure, and MIME sniffing.
**Remediation.** Terminate TLS with HSTS (includeSubDomains, preload) and publish a nonce-based CSP at the edge.
**Vector.** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`
**Evidence.**
```
strict-transport-security: (absent)
content-security-policy: (absent)
x-frame-options: (absent)
```

### 7. 14 subdomains disclosed via certificate transparency

- **ID:** RS-2977BD29
- **Severity:** INFO- **Asset:** ``
- **Phase:** reconnaissance
- **Confidence:** high
- **Tool:** crt.sh
**Description.** CT logs expose staging, dev and internal hostnames that are not referenced publicly elsewhere.
**Impact.** Expands the attack surface; staging systems often lack production controls.
**Remediation.** Inventory every CT-disclosed name, retire unused ones, and monitor new certificates for the domain.
**Evidence.**
```
dev.acme-corp.example
staging.acme-corp.example
jenkins.acme-corp.example
vpn-old.acme-corp.example
```


---

## 6. Remediation Roadmap

### Within 24 hours
- **Unauthenticated Redis exposed to the internet** (203.0.113.24:6379) — Bind Redis to 127.0.0.1 or a private interface, set a strong `requirepass`, disable `CONFIG`/`MODULE`, and block 6379 at the edge.

### Within 7 days
- **SQL injection in product category filter** (https://www.acme-corp.example/shop?cat=12) — Replace string concatenation with parameterised statements in `CatalogController::filter()`, disable verbose SQL errors, and add a regression test with a malicious `cat` value.
- **CORS reflects arbitrary origins with credentials** (https://api.acme-corp.example/v2/profile) — Replace origin reflection with a strict allowlist and never combine wildcards with credentials.

### Within 30 days
- **CVE-2021-41773: Apache path traversal (version match)** (203.0.113.10:8080) — Upgrade httpd to 2.4.51 or later; verify with `httpd -v` and retest.
- **Dangling CNAME: legacy.acme-corp.example** (legacy.acme-corp.example) — Remove the DNS record or re-claim the resource, and add CNAME hygiene checks to the deployment pipeline.

### Within 90 days
- **Missing HTTP security headers** (https://www.acme-corp.example) — Terminate TLS with HSTS (includeSubDomains, preload) and publish a nonce-based CSP at the edge.
- **14 subdomains disclosed via certificate transparency** () — Inventory every CT-disclosed name, retire unused ones, and monitor new certificates for the domain.


---

## 7. Detection & Blue Team Guidance

### Detection opportunities for the blue team

| Activity | Telemetry source | Suggested detection |
|---|---|---|
| Port/service scanning | Firewall, NetFlow | One source touching >20 distinct ports within 60s |
| Content discovery | Web server logs | >100 404s from one source in 5 min |
| Injection attempts | WAF, app logs | SQL/XSS metacharacter patterns in query strings |
| Credential attempts | auth.log / 4625 | >5 failures across multiple accounts from one source |
| Vulnerability scanning | IDS signatures | Nuclei/Nikto user-agents and template probe paths |
| Tor egress | Proxy/DNS logs | Connections to known Tor exit-node lists |
| Injection to data access | T1190 | WAF matches on quote/union/sleep patterns, DB error pages in logs, unusual outbound traffic from the app server. |
| Cross-origin data theft | T1185, T1539 | Requests with unexpected Origin headers, ACAO reflecting arbitrary origins. |
| Subdomain takeover | T1584 | DNS records pointing at unclaimed provider names; monitoring of CNAME targets. |
| Internet-exposed management service | T1133, T1021 | New inbound sessions to 6379/27017/9200/2375 from external ranges; process trees spawning shells from DB services. |

Because version-based CVEs were identified, ensure vulnerability management continuously reconciles installed versions against the CVE feed rather than relying on periodic scans.

**Purple-team check**: replay each row above in the test window and confirm an alert fires. Rows with no alert are the gaps to close first.

---

## 8. Appendix — Host Inventory

### `203.0.113.10` — www.acme-corp.example
| Port | Service | Product | Version |
|---|---|---|---|
| 443/tcp | https | nginx | 1.24.0 |
| 80/tcp | http | nginx | 1.24.0 |
| 22/tcp | ssh | OpenSSH | 8.2p1 |
Technologies: nginx, react, cloudflare, php

### `203.0.113.24` — cache.acme-corp.example
| Port | Service | Product | Version |
|---|---|---|---|
| 6379/tcp | redis | Redis | 6.2.6 |
Technologies: redis


---

*Generated by RedStrike 2.0 · RedStrike Security · CONFIDENTIAL*
*Analysis source: offline-analyst+skills-pack*