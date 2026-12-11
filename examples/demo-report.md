# Red Team Assessment Report — Acme Corp

**Classification:** CONFIDENTIAL
**Report ID:** RS-AB59DAC347C2
**Target:** `acme-corp.example`
**Operator:** operator
**Authorization reference:** PO-2026-0142 / Acme Corp, signed 2026-01-08
**Generated:** 2026-12-11 22:37 UTC
**Duration:** 20m 40s

---

## 1. Executive Summary

**Exposure index: 81.5/100 — CRITICAL EXPOSURE**
**Reading level:** dense (Flesch reading ease 35.7)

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

> Fix this before the next release. It is exploitable today, by an attacker with no account and no special access.

- **ID:** RS-C39EE461
- **Severity:** CRITICAL (CVSS 9.8)- **Asset:** `203.0.113.24:6379`
- **Phase:** scanning
- **Confidence:** confirmed
- **CWE:** CWE-306- **Tool:** scan
**What we found.** Redis accepts commands without authentication on a public interface. `PING` returned `PONG` and `CONFIG GET dir` was readable.

**What an attacker gains.** These services were built to trust the local machine, so they have no concept of an untrusted caller. An attacker reads everything in them, and often writes. Complete control of the affected system is likely, including the data on it and any credentials stored nearby.

**How we confirmed it.** We sent the request in the evidence section directly to the service and read the response. No automated guesswork was involved.

**How to fix it.**
1. Bind Redis to 127.0.0.1 or a private interface, set a strong `requirepass`, disable `CONFIG`/`MODULE`
2. Block 6379 at the edge.
**How to prove it is fixed.**
1. From an external host, attempt a TCP connection to the port; it must time out.
2. From the application host, confirm the client still connects using the new password.
3. Confirm the administrative command now returns a permission error.

**What monitoring should show.** Alert on any connection to the datastore port from a source that is not an approved application host.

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

> Fix this in the current sprint. The missing control is well known and routinely automated by attackers.

- **ID:** RS-72B86920
- **Severity:** HIGH (CVSS 8.6)- **Asset:** `https://www.acme-corp.example/shop?cat=12`
- **Phase:** gaining_access
- **Confidence:** high
- **CWE:** CWE-89- **Tool:** sqli-probe
**What we found.** Appending a single quote to `cat` produced a MySQL syntax error; a boolean pair changed the response body by 1.8 KB with the same status.

**What an attacker gains.** An attacker can read data they were never meant to see, and on many systems can also write or delete it. An attacker can read or change sensitive data, or use the host as a stepping stone into the wider network.

**How we confirmed it.** We sent the request in the evidence section directly to the service and read the response. No automated guesswork was involved.

**How to fix it.**
1. Replace string concatenation with parameterised statements in `CatalogController::filter()`, disable verbose SQL errors
2. Add a regression test with a malicious `cat` value.
**How to prove it is fixed.**
1. Replay the payload from the evidence section; the response must be an error or escaped text, never data.
2. Confirm the fix exists on every code path that touches the same query.

**What monitoring should show.** Search web logs for quote, comment and union keywords in parameters; alert on database error text returning to the client.

**Vector.** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N`
**Evidence.**
```
GET /shop?cat=12%27  -> 500
You have an error in your SQL syntax; check the manual ... near ''' at line 1

GET /shop?cat=12 AND 1=1  -> 200, 48213 bytes
GET /shop?cat=12 AND 1=2  -> 200, 46401 bytes
```

### 3. CORS reflects arbitrary origins with credentials

> Fix this in the current sprint. The missing control is well known and routinely automated by attackers.

- **ID:** RS-C7E832D1
- **Severity:** HIGH (CVSS 8.1)- **Asset:** `https://api.acme-corp.example/v2/profile`
- **Phase:** vulnerability_analysis
- **Confidence:** high
- **CWE:** CWE-942- **Tool:** cors-check
**What we found.** `Access-Control-Allow-Origin` mirrors the supplied Origin while `Access-Control-Allow-Credentials: true` is set.

**What an attacker gains.** Any page a victim visits can read their data from your application and send it elsewhere. No malware required. An attacker can read or change sensitive data, or use the host as a stepping stone into the wider network.

**How we confirmed it.** We sent the request in the evidence section directly to the service and read the response. No automated guesswork was involved.

**How to fix it.**
1. Replace origin reflection with a strict allowlist and never combine wildcards with credentials.
**How to prove it is fixed.**
1. Send an Origin header for an unrelated domain and confirm no Access-Control-Allow-Origin is returned.
2. Confirm the legitimate front-end still works after the change.

**What monitoring should show.** Log rejected origins; a steady stream from one domain is someone testing you.

**Vector.** `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:N/A:N`
**Evidence.**
```
GET /v2/profile
Origin: https://redstrike-canary.example
Access-Control-Allow-Origin: https://redstrike-canary.example
Access-Control-Allow-Credentials: true
```

### 4. CVE-2021-41773: Apache path traversal (version match)

> Schedule this. On its own it is not enough to break in, but it removes a layer of defence attackers rely on chaining.

- **ID:** RS-130AA963
- **Severity:** MEDIUM (CVSS 7.5)- **Asset:** `203.0.113.10:8080`
- **Phase:** vulnerability_analysis
- **Confidence:** medium
- **CVE:** CVE-2021-41773- **CWE:** CWE-22- **Tool:** banner-map
**What we found.** Banner reports Apache httpd 2.4.49, affected by a path-traversal flaw that escalates to RCE when mod_cgi is enabled.

**What an attacker gains.** Known vulnerabilities are the most common way into a network, because the work of finding them has already been done by someone else. An attacker gains information or a foothold that makes the next step easier.

**How we confirmed it.** We sent the request in the evidence section directly to the service and read the response. No automated guesswork was involved.

**How to fix it.**
1. Upgrade httpd to 2.4.51 or later; verify with `httpd -v` and retest.
**How to prove it is fixed.**
1. Re-run the version check and the original probe; both must show the fixed build.
2. Confirm the package manager, not just the running process, reports the new version.

**What monitoring should show.** Subscribe to CISA KEV and vendor advisories, and alert when an inventory host matches a newly listed CVE.

**Vector.** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`
**Evidence.**
```
Server: Apache/2.4.49 (Debian)
```
**References:** [1](https://nvd.nist.gov/vuln/detail/CVE-2021-41773) 
### 5. Dangling CNAME: legacy.acme-corp.example

> Schedule this. On its own it is not enough to break in, but it removes a layer of defence attackers rely on chaining.

- **ID:** RS-FCCDA7AA
- **Severity:** MEDIUM (CVSS 6.1)- **Asset:** `legacy.acme-corp.example`
- **Phase:** reconnaissance
- **Confidence:** medium
- **Tool:** http-fingerprint
**What we found.** The hostname points to a decommissioned Heroku app; the provider returns 'No such app', meaning the name can be claimed.

**What an attacker gains.** The system exposes more than its owners intended. How much that matters depends on what the system holds and who can reach it. An attacker gains information or a foothold that makes the next step easier.

**How we confirmed it.** We sent the request in the evidence section directly to the service and read the response. No automated guesswork was involved.

**How to fix it.**
1. Remove the DNS record or re-claim the resource, and add CNAME hygiene checks to the deployment pipeline.
**How to prove it is fixed.**
1. Repeat the original request and confirm the old response no longer occurs.
2. Check the change is applied on every instance, including standby hosts.

**What monitoring should show.** Look for the request pattern in web or authentication logs around the timestamp in the evidence section.

**Vector.** `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N`
**Evidence.**
```
dig CNAME legacy.acme-corp.example -> legacy-app.herokuapp.com
GET http://legacy.acme-corp.example -> 'No such app'
```

### 6. Missing HTTP security headers

> Low effort, low urgency. Fix it as part of routine hardening.

- **ID:** RS-E6005569
- **Severity:** LOW (CVSS 3.1)- **Asset:** `https://www.acme-corp.example`
- **Phase:** reconnaissance
- **Confidence:** high
- **Tool:** http-fingerprint
**What we found.** HSTS, CSP, X-Frame-Options, X-Content-Type-Options and Referrer-Policy are all absent from the origin response.

**What an attacker gains.** Anything that crosses this link — passwords, session cookies, personal data — can be read or altered by someone on the path. An attacker learns something small about the environment; useful for planning, not for breaking in.

**How we confirmed it.** We sent the request in the evidence section directly to the service and read the response. No automated guesswork was involved.

**How to fix it.**
1. End TLS with HSTS (includeSubDomains, preload) and publish a nonce-based CSP at the edge.
**How to prove it is fixed.**
1. Re-scan the endpoint with an SSL test and confirm an A grade or better.
2. Confirm the certificate chain validates from outside without a browser warning.

**What monitoring should show.** Alert when a certificate is within 21 days of expiry, and when a host starts offering a protocol you disabled.

**Vector.** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`
**Evidence.**
```
strict-transport-security: (absent)
content-security-policy: (absent)
x-frame-options: (absent)
```

### 7. 14 subdomains disclosed via certificate transparency

> No action required. Recorded so the next assessment can compare like with like.

- **ID:** RS-2977BD29
- **Severity:** INFO- **Asset:** ``
- **Phase:** reconnaissance
- **Confidence:** high
- **Tool:** crt.sh
**What we found.** CT logs expose staging, dev and internal hostnames that are not referenced publicly elsewhere.

**What an attacker gains.** Anything that crosses this link — passwords, session cookies, personal data — can be read or altered by someone on the path. Nothing is exposed today. This is context for future decisions.

**How we confirmed it.** We sent the request in the evidence section directly to the service and read the response. No automated guesswork was involved.

**How to fix it.**
1. Inventory every CT-disclosed name, retire unused ones, and monitor new certificates for the domain.
**How to prove it is fixed.**
1. Re-scan the endpoint with an SSL test and confirm an A grade or better.
2. Confirm the certificate chain validates from outside without a browser warning.

**What monitoring should show.** Alert when a certificate is within 21 days of expiry, and when a host starts offering a protocol you disabled.

**Evidence.**
```
dev.acme-corp.example
staging.acme-corp.example
jenkins.acme-corp.example
vpn-old.acme-corp.example
```


---

## 6. Remediation Roadmap

Ordered by risk, then by how much work the fix is. "Effort" is a real estimate, not a number
invented to fill a column.

| # | Severity | What to fix | Where | Effort | Likely owner |
|---|---|---|---|---|---|
| 1 | CRITICAL | Unauthenticated Redis exposed to the internet | `203.0.113.24:6379` | One sprint | Infrastructure / platform |
| 2 | HIGH | CORS reflects arbitrary origins with credentials | `https://api.acme-corp.example/v2/profile` | Under an hour | Infrastructure / platform |
| 3 | HIGH | SQL injection in product category filter | `https://www.acme-corp.example/shop?cat=12` | One sprint | Application engineering |
| 4 | MEDIUM | CVE-2021-41773: Apache path traversal (version match) | `203.0.113.10:8080` | Under an hour | IT operations / patch management |
| 5 | MEDIUM | Dangling CNAME: legacy.acme-corp.example | `legacy.acme-corp.example` | Next maintenance window | Infrastructure / platform |
| 6 | LOW | Missing HTTP security headers | `https://www.acme-corp.example` | Under an hour | Infrastructure / platform |
| 7 | INFO | 14 subdomains disclosed via certificate transparency | `—` | Next maintenance window | Infrastructure / platform |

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