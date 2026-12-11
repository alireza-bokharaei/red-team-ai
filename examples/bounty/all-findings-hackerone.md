# acme-corp.example — vulnerability report

Program: **HackerOne** · Findings: **7** · Prepared: 2026-12-11

## Summary

We tested acme-corp.example within the program's scope and found 7 issues. Each one below is independently reproducible from the steps given.

| # | Severity | Finding | Asset |
|---|---|---|---|
| 1 | Critical | Unauthenticated Redis exposed to the internet | 203.0.113.24:6379 |
| 2 | High | SQL injection in product category filter | https://www.acme-corp.example/shop?cat=12 |
| 3 | High | CORS reflects arbitrary origins with credentials | https://api.acme-corp.example/v2/profile |
| 4 | Medium | CVE-2021-41773: Apache path traversal (version match) | 203.0.113.10:8080 |
| 5 | Medium | Dangling CNAME: legacy.acme-corp.example | legacy.acme-corp.example |
| 6 | Low | Missing HTTP security headers | https://www.acme-corp.example |
| 7 | Info | 14 subdomains disclosed via certificate transparency | acme-corp.example |

---

## 1. Unauthenticated Redis exposed to the internet

**Program:** acme-corp-external  
**Asset:** http://203.0.113.24:6379  
**Severity:** Critical (P1)  
**CVSS 3.1:** 9.8 — `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`  
**Weakness:** CWE-306  
**Reported:** 2026-12-11

### Weakness

CWE-306 (Missing Authentication for Critical Function)

### Summary

Redis accepts commands without authentication on a public interface. `PING` returned `PONG` and `CONFIG GET dir` was readable.

A database or cache is reachable from the network without a password. We sent one command and it answered.

### Steps to reproduce

1. Connect to the Redis instance on 203.0.113.24:6379 (TCP, no browser involved).
2. Prepare the request described in the proof of concept below.
3. Observe the response described in the impact section: unauthenticated Redis exposed to the internet.

### Proof of concept

```bash
redis-cli -h 203.0.113.24 ping
PONG

redis-cli -h 203.0.113.24 config get dir
1) "dir"
2) "/var/lib/redis"
```

### Impact

These services were built to trust the local machine, so they have no concept of an untrusted caller. An attacker reads everything in them, and often writes. Complete control of the affected system is likely, including the data on it and any credentials stored nearby.

Fix this before the next release. It is exploitable today, by an attacker with no account and no special access.

### Remediation

1. Bind Redis to 127.0.0.1 or a private interface, set a strong `requirepass`, disable `CONFIG`/`MODULE`
2. Block 6379 at the edge.

### References

- https://redis.io/docs/management/security/
- https://cwe.mitre.org/data/definitions/306.html

---

*Testing was performed within the program's scope and rules. No data was modified, and no persistence, denial of service or social engineering was involved. The evidence above was captured on the date shown.*

---

## 2. SQL injection in product category filter

**Program:** acme-corp-external  
**Asset:** https://www.acme-corp.example/shop?cat=12  
**Severity:** High (P2)  
**CVSS 3.1:** 8.6 — `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N`  
**Weakness:** CWE-89  
**Reported:** 2026-12-11

### Weakness

CWE-89 (SQL Injection)

### Summary

Appending a single quote to `cat` produced a MySQL syntax error; a boolean pair changed the response body by 1.8 KB with the same status.

Input from the browser reaches a database or command interpreter without being separated from the instruction. The application cannot tell data from code.

### Steps to reproduce

1. Browse to https://www.acme-corp.example/shop?cat=12.
2. Send the request shown in the proof of concept below.
3. Observe the response described in the impact section: sQL injection in product category filter.

### Proof of concept

```http
GET /shop?cat=12%27  -> 500
You have an error in your SQL syntax; check the manual ... near ''' at line 1

GET /shop?cat=12 AND 1=1  -> 200, 48213 bytes
GET /shop?cat=12 AND 1=2  -> 200, 46401 bytes
```

### Impact

An attacker can read data they were never meant to see, and on many systems can also write or delete it. An attacker can read or change sensitive data, or use the host as a stepping stone into the wider network.

Fix this in the current sprint. The missing control is well known and routinely automated by attackers.

### Remediation

1. Replace string concatenation with parameterised statements in `CatalogController::filter()`, disable verbose SQL errors
2. Add a regression test with a malicious `cat` value.

### References

- https://cwe.mitre.org/data/definitions/89.html

---

*Testing was performed within the program's scope and rules. No data was modified, and no persistence, denial of service or social engineering was involved. The evidence above was captured on the date shown.*

---

## 3. CORS reflects arbitrary origins with credentials

**Program:** acme-corp-external  
**Asset:** https://api.acme-corp.example/v2/profile  
**Severity:** High (P2)  
**CVSS 3.1:** 8.1 — `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:N/A:N`  
**Weakness:** CWE-942  
**Reported:** 2026-12-11

### Weakness

CWE-942 (Permissive Cross-domain Policy)

### Summary

`Access-Control-Allow-Origin` mirrors the supplied Origin while `Access-Control-Allow-Credentials: true` is set.

The application tells browsers that other websites are allowed to read its responses on behalf of your logged-in users.

### Steps to reproduce

1. Browse to https://api.acme-corp.example/v2/profile.
2. Send the request shown in the proof of concept below.
3. Observe the response described in the impact section: cORS reflects arbitrary origins with credentials.

### Proof of concept

```http
GET /v2/profile
Origin: https://redstrike-canary.example
Access-Control-Allow-Origin: https://redstrike-canary.example
Access-Control-Allow-Credentials: true
```

### Impact

Any page a victim visits can read their data from your application and send it elsewhere. No malware required. An attacker can read or change sensitive data, or use the host as a stepping stone into the wider network.

Fix this in the current sprint. The missing control is well known and routinely automated by attackers.

### Remediation

1. Replace origin reflection with a strict allowlist and never combine wildcards with credentials.

### References

- https://cwe.mitre.org/data/definitions/942.html

---

*Testing was performed within the program's scope and rules. No data was modified, and no persistence, denial of service or social engineering was involved. The evidence above was captured on the date shown.*

---

## 4. CVE-2021-41773: Apache path traversal (version match)

**Program:** acme-corp-external  
**Asset:** http://203.0.113.10:8080  
**Severity:** Medium (P3)  
**CVSS 3.1:** 7.5 — `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`  
**Weakness:** CWE-22  
**CVE:** CVE-2021-41773  
**Reported:** 2026-12-11

### Weakness

CWE-22 (Path Traversal)

### Summary

Banner reports Apache httpd 2.4.49, affected by a path-traversal flaw that escalates to RCE when mod_cgi is enabled.

The software on this system is a version with publicly known vulnerabilities. The exploit code is public.

### Steps to reproduce

1. Browse to http://203.0.113.10:8080.
2. Prepare the request described in the proof of concept below.
3. Observe the response described in the impact section: cVE-2021-41773: Apache path traversal (version match).
4. The affected version is documented in CVE-2021-41773; the fix is the vendor's patched release.

### Proof of concept

```bash
Server: Apache/2.4.49 (Debian)
```

### Impact

Known vulnerabilities are the most common way into a network, because the work of finding them has already been done by someone else. An attacker gains information or a foothold that makes the next step easier.

Schedule this. On its own it is not enough to break in, but it removes a layer of defence attackers rely on chaining.

### Remediation

1. Upgrade httpd to 2.4.51 or later; verify with `httpd -v` and retest.

### References

- https://nvd.nist.gov/vuln/detail/CVE-2021-41773
- https://cwe.mitre.org/data/definitions/22.html

---

*Testing was performed within the program's scope and rules. No data was modified, and no persistence, denial of service or social engineering was involved. The evidence above was captured on the date shown.*

---

## 5. Dangling CNAME: legacy.acme-corp.example

**Program:** acme-corp-external  
**Asset:** https://legacy.acme-corp.example  
**Severity:** Medium (P3)  
**CVSS 3.1:** 6.1 — `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N`  
**Reported:** 2026-12-11

### Summary

The hostname points to a decommissioned Heroku app; the provider returns 'No such app', meaning the name can be claimed.

We confirmed behaviour on this system that is weaker than it should be. The evidence below shows exactly what we sent and what came back.

### Steps to reproduce

1. Browse to https://legacy.acme-corp.example.
2. Send the request shown in the proof of concept below.
3. Observe the response described in the impact section: dangling CNAME: legacy.acme-corp.example.

### Proof of concept

```bash
dig CNAME legacy.acme-corp.example -> legacy-app.herokuapp.com
GET http://legacy.acme-corp.example -> 'No such app'
```

### Impact

The system exposes more than its owners intended. How much that matters depends on what the system holds and who can reach it. An attacker gains information or a foothold that makes the next step easier.

Schedule this. On its own it is not enough to break in, but it removes a layer of defence attackers rely on chaining.

### Remediation

1. Remove the DNS record or re-claim the resource, and add CNAME hygiene checks to the deployment pipeline.

---

*Testing was performed within the program's scope and rules. No data was modified, and no persistence, denial of service or social engineering was involved. The evidence above was captured on the date shown.*

---

## 6. Missing HTTP security headers

**Program:** acme-corp-external  
**Asset:** https://www.acme-corp.example  
**Severity:** Low (P4)  
**CVSS 3.1:** 3.1 — `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`  
**Reported:** 2026-12-11

### Summary

HSTS, CSP, X-Frame-Options, X-Content-Type-Options and Referrer-Policy are all absent from the origin response.

Traffic or stored data is protected by something outdated, misconfigured, or not protected at all.

### Steps to reproduce

1. Browse to https://www.acme-corp.example.
2. Prepare the request described in the proof of concept below.
3. Observe the response described in the impact section: missing HTTP security headers.

### Proof of concept

```bash
strict-transport-security: (absent)
content-security-policy: (absent)
x-frame-options: (absent)
```

### Impact

Anything that crosses this link — passwords, session cookies, personal data — can be read or altered by someone on the path. An attacker learns something small about the environment; useful for planning, not for breaking in.

Low effort, low urgency. Fix it as part of routine hardening.

### Remediation

1. End TLS with HSTS (includeSubDomains, preload) and publish a nonce-based CSP at the edge.

---

*Testing was performed within the program's scope and rules. No data was modified, and no persistence, denial of service or social engineering was involved. The evidence above was captured on the date shown.*

---

## 7. 14 subdomains disclosed via certificate transparency

**Program:** acme-corp-external  
**Asset:** https://acme-corp.example  
**Severity:** Informational (P5)  
**Reported:** 2026-12-11

### Summary

CT logs expose staging, dev and internal hostnames that are not referenced publicly elsewhere.

Traffic or stored data is protected by something outdated, misconfigured, or not protected at all.

### Steps to reproduce

1. Browse to https://acme-corp.example.
2. Prepare the request described in the proof of concept below.
3. Observe the response described in the impact section: 14 subdomains disclosed via certificate transparency.

### Proof of concept

```bash
dev.acme-corp.example
staging.acme-corp.example
jenkins.acme-corp.example
vpn-old.acme-corp.example
```

### Impact

Anything that crosses this link — passwords, session cookies, personal data — can be read or altered by someone on the path. Nothing is exposed today. This is context for future decisions.

No action required. Recorded so the next assessment can compare like with like.

### Remediation

1. Inventory every CT-disclosed name, retire unused ones, and monitor new certificates for the domain.

---

*Testing was performed within the program's scope and rules. No data was modified, and no persistence, denial of service or social engineering was involved. The evidence above was captured on the date shown.*
