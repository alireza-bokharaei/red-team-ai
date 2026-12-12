# Red Team Assessment Report — Acme Corp

**Classification:** CONFIDENTIAL
**Report ID:** RS-BFDEF4F72918
**Target:** `acme-corp.example`
**Operator:** operator
**Authorization reference:** PO-2026-0142 / Acme Corp, signed 2026-01-08
**Generated:** 2026-12-12 09:59 UTC
**Duration:** 20m 40s

---

## 1. Executive Summary

**Exposure index: 100.0/100 — CRITICAL EXPOSURE**
**Reading level:** dense (Flesch reading ease 30.4)

| Severity | Count |
|---|---|
| Critical | 3 |
| High | 11 |
| Medium | 3 |
| Low | 1 |
| Info | 1 |

**acme-corp.example** is critically exposed. The assessment produced **19 findings** (3 critical, 11 high, 3 medium, 1 low, 1 informational) across 2 host(s) and 4 exposed service(s). Composite exposure score: **100.0/100**.

Immediate attention is required for: Unauthenticated Redis exposed to the internet; Negative quantity accepted, reversing the order total; SAML response signature does not cover the assertion. These represent paths to direct compromise and should be treated as incidents in progress until proven otherwise.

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
| 04 | Vulnerability Analysis | ok | 14 | 302.4s |
| 01 | Reconnaissance | ok | 3 | 214.6s |
| 03 | Enumeration | ok | 0 | 173.9s |
| 09 | Reporting | ok | 0 | 2.1s |
| 10 | Remediation | ok | 0 | 0.4s |


---

## 3. Findings Overview

| ID | Severity | CVSS | Title | Asset |
|---|---|---|---|---|
| RS-C39EE461 | CRITICAL | 9.8 | Unauthenticated Redis exposed to the internet | `203.0.113.24:6379` |
| RS-09774547 | CRITICAL | — | Negative quantity accepted, reversing the order total | `Commerce Pricing, Discounts & Cart Integrity — Submit a negative or zero quantity and check whether the total reverses` |
| RS-E7231355 | CRITICAL | — | SAML response signature does not cover the assertion | `SAML federation` |
| RS-72B86920 | HIGH | 8.6 | SQL injection in product category filter | `https://www.acme-corp.example/shop?cat=12` |
| RS-C7E832D1 | HIGH | 8.1 | CORS reflects arbitrary origins with credentials | `https://api.acme-corp.example/v2/profile` |
| RS-603BE383 | HIGH | — | Privilege boundary not enforced (vertical escalation) | `GET https://portal.acme-corp.example/admin/users` |
| RS-18DA55B2 | HIGH | — | Object-level authorisation missing (IDOR) | `GET https://portal.acme-corp.example/api/invoices/4112` |
| RS-9547CEF1 | HIGH | — | Password reset link built from an attacker-controlled host header | `Account Lifecycle & Recovery Logic — Poison the reset link through the Host or X-Forwarded-Host header` |
| RS-C02E7312 | HIGH | — | Single-use coupon reusable or replayable | `Commerce Pricing, Discounts & Cart Integrity — Apply the same coupon more than once and to ineligible items` |
| RS-B07EBF87 | HIGH | — | SQL injection in parameter 'category' | `https://shop.acme.example/product?category=books` |
| RS-CACE00ED | HIGH | — | Public client without PKCE | `OAUTH federation` |
| RS-421959C8 | HIGH | — | IdP metadata does not require signed assertions | `SSO federation` |
| RS-61D3DEE1 | HIGH | — | Client secret present in a supplied configuration | `SSO federation` |
| RS-2EB49D9E | HIGH | — | PKCE not required for the registered client | `OIDC federation` |
| RS-130AA963 | MEDIUM | 7.5 | CVE-2021-41773: Apache path traversal (version match) | `203.0.113.10:8080` |
| RS-FCCDA7AA | MEDIUM | 6.1 | Dangling CNAME: legacy.acme-corp.example | `legacy.acme-corp.example` |
| RS-AE071199 | MEDIUM | — | Device authorisation grant enabled | `OAUTH federation` |
| RS-E6005569 | LOW | 3.1 | Missing HTTP security headers | `https://www.acme-corp.example` |
| RS-2977BD29 | INFO | — | 14 subdomains disclosed via certificate transparency | `` |



---

## 4. Attack Chains

### Validated exposure chains

**1. Injection to data access** · MITRE T1190

- *Technique*: Turn SQL/command injection in the web tier into database read, file read, or OS command execution.
- *Enabled by*: SQL injection in product category filter, CORS reflects arbitrary origins with credentials, SQL injection in parameter 'category'
- *What the SOC sees*: WAF matches on quote/union/sleep patterns, DB error pages in logs, unusual outbound traffic from the app server.
- *Control that breaks it*: Parameterised queries, argument arrays instead of shells, least-privilege DB and service accounts, verbose errors disabled.

**2. Cross-origin data theft** · MITRE T1185, T1539

- *Technique*: Read authenticated API responses from an attacker page via permissive CORS.
- *Enabled by*: CORS reflects arbitrary origins with credentials, SQL injection in parameter 'category', Missing HTTP security headers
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
- **Severity:** CRITICAL (CVSS 9.8)
- **Asset:** `203.0.113.24:6379`
- **Phase:** scanning
- **Confidence:** confirmed

- **CWE:** CWE-306
- **Tool:** scan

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




### 2. Negative quantity accepted, reversing the order total

> Fix this before the next release. It is exploitable today, by an attacker with no account and no special access.

- **ID:** RS-09774547
- **Severity:** CRITICAL
- **Asset:** `Commerce Pricing, Discounts & Cart Integrity — Submit a negative or zero quantity and check whether the total reverses`
- **Phase:** vulnerability_analysis
- **Confidence:** high


- **Tool:** logic-playbook

**What we found.** While testing commerce pricing, discounts & cart integrity, the check “Submit a negative or zero quantity and check whether the total reverses” was confirmed to fail against the live application. Reproduction: Add an item to the cart, intercept the update request, set quantity to -1, and read the resulting order total. Repeat with 0 and with a decimal such as 0.4. Expected behaviour: The server rejects the value or clamps it to a valid quantity; the total never drops. The evidence below is the operator's record of what the application actually did; the test was performed manually because the defect is a violation of business intent rather than a signature a scanner can match.

**What an attacker gains.** The system exposes more than its owners intended. How much that matters depends on what the system holds and who can reach it. Complete control of the affected system is likely, including the data on it and any credentials stored nearby.

**How we confirmed it.** We sent the request in the evidence section directly to the service and read the response. No automated guesswork was involved.


**How to fix it.**
1. Validate quantity as an integer within 1..stock_limit before any arithmetic
2. Store money as integer minor units so a sign error cannot silently invert a total.


**How to prove it is fixed.**
1. Repeat the original request and confirm the old response no longer occurs.
2. Check the change is applied on every instance, including standby hosts.


**What monitoring should show.** Look for the request pattern in web or authentication logs around the timestamp in the evidence section.



**Evidence.**
```
PLAYBOOK  ecommerce-pricing — Commerce Pricing, Discounts & Cart Integrity
STEP      negative-quantity: Submit a negative or zero quantity and check whether the total reverses
PROCEDURE Add an item to the cart, intercept the update request, set quantity to -1, and read the resulting order total. Repeat with 0 and with a decimal such as 0.4.
EXPECTED  The server rejects the value or clamps it to a valid quantity; the total never drops.
RESULT    vulnerable
NOTES     quantity=-1 accepted; order total became -€42.00
```





### 3. SAML response signature does not cover the assertion

> Fix this before the next release. It is exploitable today, by an attacker with no account and no special access.

- **ID:** RS-E7231355
- **Severity:** CRITICAL
- **Asset:** `SAML federation`
- **Phase:** vulnerability_analysis
- **Confidence:** high


- **Tool:** federation-review

**What we found.** The signature must cover the assertion that is consumed, not only the enclosing Response element. The configuration reviewed does not satisfy it: The Response is signed, but 1 of 1 Assertion element(s) carry no <ds:Signature>. NameID observed: alice.chen@acme-corp.example

**What an attacker gains.** The system exposes more than its owners intended. How much that matters depends on what the system holds and who can reach it. Complete control of the affected system is likely, including the data on it and any credentials stored nearby.

**How we confirmed it.** We sent the request in the evidence section directly to the service and read the response. No automated guesswork was involved.


**How to fix it.**
1. Reproduce the issue using the evidence in this report.
2. Apply the vendor's current patch, or the configuration change described above.
3. Re-test with the same request and confirm the response has changed.


**How to prove it is fixed.**
1. Repeat the original request and confirm the old response no longer occurs.
2. Check the change is applied on every instance, including standby hosts.


**What monitoring should show.** Look for the request pattern in web or authentication logs around the timestamp in the evidence section.



**Evidence.**
```
The Response is signed, but 1 of 1 Assertion element(s) carry no <ds:Signature>. NameID observed: alice.chen@acme-corp.example
```

**References:** [1](SAML 2.0 Core §5.4.2; OWASP SAML Security Cheat Sheet) 




### 4. SQL injection in product category filter

> Fix this in the current sprint. The missing control is well known and routinely automated by attackers.

- **ID:** RS-72B86920
- **Severity:** HIGH (CVSS 8.6)
- **Asset:** `https://www.acme-corp.example/shop?cat=12`
- **Phase:** gaining_access
- **Confidence:** high

- **CWE:** CWE-89
- **Tool:** sqli-probe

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





### 5. CORS reflects arbitrary origins with credentials

> Fix this in the current sprint. The missing control is well known and routinely automated by attackers.

- **ID:** RS-C7E832D1
- **Severity:** HIGH (CVSS 8.1)
- **Asset:** `https://api.acme-corp.example/v2/profile`
- **Phase:** vulnerability_analysis
- **Confidence:** high

- **CWE:** CWE-942
- **Tool:** cors-check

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
Origin: https://hornet-canary.example
Access-Control-Allow-Origin: https://hornet-canary.example
Access-Control-Allow-Credentials: true
```





### 6. Privilege boundary not enforced (vertical escalation)

> Fix this in the current sprint. The missing control is well known and routinely automated by attackers.

- **ID:** RS-603BE383
- **Severity:** HIGH
- **Asset:** `GET https://portal.acme-corp.example/admin/users`
- **Phase:** vulnerability_analysis
- **Confidence:** high


- **Tool:** authz-matrix

**What we found.** The policy declared for this endpoint requires admin, yet a user session receives exactly the same payload as svc-admin. The role check is missing or applied only in the interface.

**What an attacker gains.** A stolen or guessed token is a full account takeover without touching a password, so password resets do not help. An attacker can read or change sensitive data, or use the host as a stepping stone into the wider network.

**How we confirmed it.** We sent the request in the evidence section directly to the service and read the response. No automated guesswork was involved.


**How to fix it.**
1. Enforce the authorisation decision on the server for every request, keyed on the authenticated subject and the object's owner — not on the UI hiding the button.
2. Write a regression test for the exact identity pair below.


**How to prove it is fixed.**
1. Log in twice and confirm the tokens differ and old ones stop working after logout.
2. Confirm the cookie attributes are present in the Set-Cookie header.


**What monitoring should show.** Alert on the same session token used from two distant countries within an hour.



**Evidence.**
```
declared policy: min_role=admin
alice.chen   (user) → user: HTTP 200, 143 bytes, keys=last_login,role,user
svc-admin    (admin) → admin: HTTP 200, 143 bytes, keys=last_login,role,user
content digest 94abc731bfc71813bae8f5be — identical bodies
```





### 7. Object-level authorisation missing (IDOR)

> Fix this in the current sprint. The missing control is well known and routinely automated by attackers.

- **ID:** RS-18DA55B2
- **Severity:** HIGH
- **Asset:** `GET https://portal.acme-corp.example/api/invoices/4112`
- **Phase:** vulnerability_analysis
- **Confidence:** high


- **Tool:** authz-matrix

**What we found.** r.moreau asked for the object that belongs to alice.chen (GET https://portal.acme-corp.example/api/invoices/4112) and received byte-identical content to what the owner receives. Ownership is not checked.

**What an attacker gains.** The system exposes more than its owners intended. How much that matters depends on what the system holds and who can reach it. An attacker can read or change sensitive data, or use the host as a stepping stone into the wider network.

**How we confirmed it.** We sent the request in the evidence section directly to the service and read the response. No automated guesswork was involved.


**How to fix it.**
1. Enforce the authorisation decision on the server for every request, keyed on the authenticated subject and the object's owner — not on the UI hiding the button.
2. Write a regression test for the exact identity pair below.


**How to prove it is fixed.**
1. Repeat the original request and confirm the old response no longer occurs.
2. Check the change is applied on every instance, including standby hosts.


**What monitoring should show.** Look for the request pattern in web or authentication logs around the timestamp in the evidence section.



**Evidence.**
```
REQUEST (as r.moreau)
GET https://portal.acme-corp.example/api/invoices/4112

r.moreau     → user: HTTP 200, 81 bytes, keys=iban,invoice,owner,total
alice.chen   → user: HTTP 200, 81 bytes, keys=iban,invoice,owner,total   (owner)
content digest 2c1abf5c32a13814c4fcccb9 — identical bodies for a record owned by alice.chen
```





### 8. Password reset link built from an attacker-controlled host header

> Fix this in the current sprint. The missing control is well known and routinely automated by attackers.

- **ID:** RS-9547CEF1
- **Severity:** HIGH
- **Asset:** `Account Lifecycle & Recovery Logic — Poison the reset link through the Host or X-Forwarded-Host header`
- **Phase:** vulnerability_analysis
- **Confidence:** high


- **Tool:** logic-playbook

**What we found.** While testing account lifecycle & recovery logic, the check “Poison the reset link through the Host or X-Forwarded-Host header” was confirmed to fail against the live application. Reproduction: Trigger a reset with Host attacker.example and read the resulting email; the link's domain shows where the token will be sent next. Expected behaviour: Links are built from a fixed, configured base URL, never from the request host. The evidence below is the operator's record of what the application actually did; the test was performed manually because the defect is a violation of business intent rather than a signature a scanner can match.

**What an attacker gains.** A stolen or guessed token is a full account takeover without touching a password, so password resets do not help. An attacker can read or change sensitive data, or use the host as a stepping stone into the wider network.

**How we confirmed it.** We sent the request in the evidence section directly to the service and read the response. No automated guesswork was involved.


**How to fix it.**
1. Build absolute URLs from a configured base URL
2. Otherwise validate Host against an allow-list and disable X-Forwarded-Host trust at the edge.


**How to prove it is fixed.**
1. Log in twice and confirm the tokens differ and old ones stop working after logout.
2. Confirm the cookie attributes are present in the Set-Cookie header.


**What monitoring should show.** Alert on the same session token used from two distant countries within an hour.



**Evidence.**
```
PLAYBOOK  account-recovery — Account Lifecycle & Recovery Logic
STEP      reset-host-header: Poison the reset link through the Host or X-Forwarded-Host header
PROCEDURE Trigger a reset with Host attacker.example and read the resulting email; the link's domain shows where the token will be sent next.
EXPECTED  Links are built from a fixed, configured base URL, never from the request host.
RESULT    vulnerable
NOTES     reset link used Host: attacker.example
```





### 9. Single-use coupon reusable or replayable

> Fix this in the current sprint. The missing control is well known and routinely automated by attackers.

- **ID:** RS-C02E7312
- **Severity:** HIGH
- **Asset:** `Commerce Pricing, Discounts & Cart Integrity — Apply the same coupon more than once and to ineligible items`
- **Phase:** vulnerability_analysis
- **Confidence:** high


- **Tool:** logic-playbook

**What we found.** While testing commerce pricing, discounts & cart integrity, the check “Apply the same coupon more than once and to ineligible items” was confirmed to fail against the live application. Reproduction: Apply a single-use coupon twice in one order, in two concurrent requests, and on a second order from the same account. Expected behaviour: The second attempt is refused with a clear message; the discount is consumed once. The evidence below is the operator's record of what the application actually did; the test was performed manually because the defect is a violation of business intent rather than a signature a scanner can match.

**What an attacker gains.** The system exposes more than its owners intended. How much that matters depends on what the system holds and who can reach it. An attacker can read or change sensitive data, or use the host as a stepping stone into the wider network.

**How we confirmed it.** We sent the request in the evidence section directly to the service and read the response. No automated guesswork was involved.


**How to fix it.**
1. Mark redemption atomically in the same transaction that creates the order (UPDATE ...
2. WHERE redeemed_at IS NULL), never with a read-then-write pair.


**How to prove it is fixed.**
1. Repeat the original request and confirm the old response no longer occurs.
2. Check the change is applied on every instance, including standby hosts.


**What monitoring should show.** Look for the request pattern in web or authentication logs around the timestamp in the evidence section.



**Evidence.**
```
PLAYBOOK  ecommerce-pricing — Commerce Pricing, Discounts & Cart Integrity
STEP      coupon-reuse: Apply the same coupon more than once and to ineligible items
PROCEDURE Apply a single-use coupon twice in one order, in two concurrent requests, and on a second order from the same account.
EXPECTED  The second attempt is refused with a clear message; the discount is consumed once.
RESULT    vulnerable
NOTES     WELCOME10 applied on two consecutive orders
```





### 10. SQL injection in parameter 'category'

> Fix this in the current sprint. The missing control is well known and routinely automated by attackers.

- **ID:** RS-B07EBF87
- **Severity:** HIGH
- **Asset:** `https://shop.acme.example/product?category=books`
- **Phase:** vulnerability_analysis
- **Confidence:** high

- **CWE:** CWE-89
- **Tool:** web-probe

**What we found.** The 'category' parameter changes the server's response according to the truth value of an injected SQL condition (single-quote string). This is differential proof, not a signature match: identical control requests returned identical bytes, while the true and false conditions produced stable, different responses.

**What an attacker gains.** An attacker can read data they were never meant to see, and on many systems can also write or delete it. An attacker can read or change sensitive data, or use the host as a stepping stone into the wider network.

**How we confirmed it.** We sent the request in the evidence section directly to the service and read the response. No automated guesswork was involved.


**How to fix it.**
1. Use parameterised queries for every value; never concatenate input into SQL.
2. Add a least-privilege database account, and keep database errors out of responses.


**How to prove it is fixed.**
1. Replay the payload from the evidence section; the response must be an error or escaped text, never data.
2. Confirm the fix exists on every code path that touches the same query.


**What monitoring should show.** Search web logs for quote, comment and union keywords in parameters; alert on database error text returning to the client.



**Evidence.**
```
URL: https://shop.acme.example/product?category=books
parameter: category
context: single-quote string
response excerpt:
<h1>Books</h1><li>SQL and the web</li>
```





### 11. Public client without PKCE

> Fix this in the current sprint. The missing control is well known and routinely automated by attackers.

- **ID:** RS-CACE00ED
- **Severity:** HIGH
- **Asset:** `OAUTH federation`
- **Phase:** vulnerability_analysis
- **Confidence:** high


- **Tool:** federation-review

**What we found.** Public clients must send a code_challenge using S256. The configuration reviewed does not satisfy it: response_type=code with no code_challenge in the request.

**What an attacker gains.** The system exposes more than its owners intended. How much that matters depends on what the system holds and who can reach it. An attacker can read or change sensitive data, or use the host as a stepping stone into the wider network.

**How we confirmed it.** We sent the request in the evidence section directly to the service and read the response. No automated guesswork was involved.


**How to fix it.**
1. Reproduce the issue using the evidence in this report.
2. Apply the vendor's current patch, or the configuration change described above.
3. Re-test with the same request and confirm the response has changed.


**How to prove it is fixed.**
1. Repeat the original request and confirm the old response no longer occurs.
2. Check the change is applied on every instance, including standby hosts.


**What monitoring should show.** Look for the request pattern in web or authentication logs around the timestamp in the evidence section.



**Evidence.**
```
response_type=code with no code_challenge in the request.
```

**References:** [1](RFC 7636; OAuth 2.0 Security BCP §2.1) 




### 12. IdP metadata does not require signed assertions

> Fix this in the current sprint. The missing control is well known and routinely automated by attackers.

- **ID:** RS-421959C8
- **Severity:** HIGH
- **Asset:** `SSO federation`
- **Phase:** vulnerability_analysis
- **Confidence:** high


- **Tool:** federation-review

**What we found.** WantAssertionsSigned must be true on the SP side. The configuration reviewed does not satisfy it: WantAssertionsSigned was absent or false in the supplied metadata.

**What an attacker gains.** The system exposes more than its owners intended. How much that matters depends on what the system holds and who can reach it. An attacker can read or change sensitive data, or use the host as a stepping stone into the wider network.

**How we confirmed it.** We sent the request in the evidence section directly to the service and read the response. No automated guesswork was involved.


**How to fix it.**
1. Reproduce the issue using the evidence in this report.
2. Apply the vendor's current patch, or the configuration change described above.
3. Re-test with the same request and confirm the response has changed.


**How to prove it is fixed.**
1. Repeat the original request and confirm the old response no longer occurs.
2. Check the change is applied on every instance, including standby hosts.


**What monitoring should show.** Look for the request pattern in web or authentication logs around the timestamp in the evidence section.



**Evidence.**
```
WantAssertionsSigned was absent or false in the supplied metadata.
```

**References:** [1](SAML 2.0 Metadata §2.4.4) 




### 13. Client secret present in a supplied configuration

> Fix this in the current sprint. The missing control is well known and routinely automated by attackers.

- **ID:** RS-61D3DEE1
- **Severity:** HIGH
- **Asset:** `SSO federation`
- **Phase:** vulnerability_analysis
- **Confidence:** high


- **Tool:** federation-review

**What we found.** Secrets must never be stored in a document that is shared or versioned. The configuration reviewed does not satisfy it: The client registration JSON contains a client_secret value.

**What an attacker gains.** On its own this is reconnaissance, not a break-in. It becomes serious when combined with a vulnerable version or a guessable internal name. An attacker can read or change sensitive data, or use the host as a stepping stone into the wider network.

**How we confirmed it.** We sent the request in the evidence section directly to the service and read the response. No automated guesswork was involved.


**How to fix it.**
1. Suppress version banners and detailed error pages in production.
2. Return a generic error page with a correlation ID, and log the detail server-side.
3. Remove internal hostnames and IP addresses from public responses and headers.
4. Keep the detail available to your own engineers through logs, not the wire.


**How to prove it is fixed.**
1. Trigger an error and an unknown path; the response must be generic.
2. Check headers and HTML comments for version strings.


**What monitoring should show.** Alert on bursts of 404s and 500s from one source — that is usually enumeration.



**Evidence.**
```
The client registration JSON contains a client_secret value.
```

**References:** [1](OWASP ASVS 2.10.3) 




### 14. PKCE not required for the registered client

> Fix this in the current sprint. The missing control is well known and routinely automated by attackers.

- **ID:** RS-2EB49D9E
- **Severity:** HIGH
- **Asset:** `OIDC federation`
- **Phase:** vulnerability_analysis
- **Confidence:** high


- **Tool:** federation-review

**What we found.** PKCE must be mandatory for public and first-party clients. The configuration reviewed does not satisfy it: The client registration disables PKCE.

**What an attacker gains.** The system exposes more than its owners intended. How much that matters depends on what the system holds and who can reach it. An attacker can read or change sensitive data, or use the host as a stepping stone into the wider network.

**How we confirmed it.** We sent the request in the evidence section directly to the service and read the response. No automated guesswork was involved.


**How to fix it.**
1. Reproduce the issue using the evidence in this report.
2. Apply the vendor's current patch, or the configuration change described above.
3. Re-test with the same request and confirm the response has changed.


**How to prove it is fixed.**
1. Repeat the original request and confirm the old response no longer occurs.
2. Check the change is applied on every instance, including standby hosts.


**What monitoring should show.** Look for the request pattern in web or authentication logs around the timestamp in the evidence section.



**Evidence.**
```
The client registration disables PKCE.
```

**References:** [1](OAuth 2.0 Security BCP §2.1.1) 




### 15. CVE-2021-41773: Apache path traversal (version match)

> Schedule this. On its own it is not enough to break in, but it removes a layer of defence attackers rely on chaining.

- **ID:** RS-130AA963
- **Severity:** MEDIUM (CVSS 7.5)
- **Asset:** `203.0.113.10:8080`
- **Phase:** vulnerability_analysis
- **Confidence:** medium
- **CVE:** CVE-2021-41773
- **CWE:** CWE-22
- **Tool:** banner-map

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




### 16. Dangling CNAME: legacy.acme-corp.example

> Schedule this. On its own it is not enough to break in, but it removes a layer of defence attackers rely on chaining.

- **ID:** RS-FCCDA7AA
- **Severity:** MEDIUM (CVSS 6.1)
- **Asset:** `legacy.acme-corp.example`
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





### 17. Device authorisation grant enabled

> Schedule this. On its own it is not enough to break in, but it removes a layer of defence attackers rely on chaining.

- **ID:** RS-AE071199
- **Severity:** MEDIUM
- **Asset:** `OAUTH federation`
- **Phase:** vulnerability_analysis
- **Confidence:** high


- **Tool:** federation-review

**What we found.** Device grants must be limited to clients that need them. The configuration reviewed does not satisfy it: Device grant is listed in the client's allowed grants.

**What an attacker gains.** The system exposes more than its owners intended. How much that matters depends on what the system holds and who can reach it. An attacker gains information or a foothold that makes the next step easier.

**How we confirmed it.** We sent the request in the evidence section directly to the service and read the response. No automated guesswork was involved.


**How to fix it.**
1. Reproduce the issue using the evidence in this report.
2. Apply the vendor's current patch, or the configuration change described above.
3. Re-test with the same request and confirm the response has changed.


**How to prove it is fixed.**
1. Repeat the original request and confirm the old response no longer occurs.
2. Check the change is applied on every instance, including standby hosts.


**What monitoring should show.** Look for the request pattern in web or authentication logs around the timestamp in the evidence section.



**Evidence.**
```
Device grant is listed in the client's allowed grants.
```

**References:** [1](RFC 8628 §5.4) 




### 18. Missing HTTP security headers

> Low effort, low urgency. Fix it as part of routine hardening.

- **ID:** RS-E6005569
- **Severity:** LOW (CVSS 3.1)
- **Asset:** `https://www.acme-corp.example`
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





### 19. 14 subdomains disclosed via certificate transparency

> No action required. Recorded so the next assessment can compare like with like.

- **ID:** RS-2977BD29
- **Severity:** INFO
- **Asset:** ``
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

## 5b. ATT&CK Coverage

ATT&CK coverage 44/100 across 12 applicable tactics: 5 exercised with findings, 2 exercised and held, 5 never tested.

| tactic | covered | status |
|---|---|---|
| Reconnaissance | 100 | tested |
| Resource Development | 0 | not-applicable |
| Initial Access | 100 | tested |
| Execution | 90 | tested |
| Persistence | 0 | blind |
| Privilege Escalation | 0 | blind |
| Defense Evasion | 0 | blind |
| Credential Access | 75 | tested |
| Discovery | 90 | tested |
| Lateral Movement | 35 | partial |
| Collection | 35 | partial |
| Command and Control | 0 | blind |
| Exfiltration | 0 | blind |
| Impact | 0 | not-applicable |

5 tactic(s) were not exercised by this engagement: Persistence, Privilege Escalation, Defense Evasion, Command and Control, Exfiltration. If that coverage matters, say so in the next scope — an untested tactic is an unknown, not a pass.


---

## 5c. Authorisation Matrix

the matrix of 5 endpoint(s) against 4 identities produced 2 divergence(s). Each one is a case where a lower-privileged or unauthenticated request received the exact bytes another account was entitled to; the evidence shows the identity pair and the content digest, so the finding can be reproduced without interpretation.

| endpoint | anonymous | alice.chen | r.moreau | svc-admin |
|---|---|---|---|---|
| `GET https://portal.acme-corp.example/api/public/status` | 200 | 200 | 200 | 200 |
| `GET https://portal.acme-corp.example/api/me` | 401 | 200 | 200 | 200 |
| `GET https://portal.acme-corp.example/api/invoices/4112` | 401 | 200 | 200 | 200 |
| `GET https://portal.acme-corp.example/api/invoices/4408` | 401 | 403 | 200 | 200 |
| `GET https://portal.acme-corp.example/admin/users` | 401 | 200 | 200 | 200 |


- **Privilege boundary not enforced (vertical escalation)** (high) — `GET https://portal.acme-corp.example/admin/users`, alice.chen vs svc-admin. The policy declared for this endpoint requires admin, yet a user session receives exactly the same payload as svc-admin. The role check is missing or applied only in the interface.

- **Object-level authorisation missing (IDOR)** (high) — `GET https://portal.acme-corp.example/api/invoices/4112`, r.moreau vs alice.chen. r.moreau asked for the object that belongs to alice.chen (GET https://portal.acme-corp.example/api/invoices/4112) and received byte-identical content to what the owner receives. Ownership is not checked.


> write methods skipped (POST, PUT): re-run with --allow-write if the client has agreed to state-changing tests



---

## 5d. Business-Logic Testing

3 of 24 business-logic checks failed and 2 could not be exercised in this environment. The blocked checks are listed so the client can arrange access and close the gap.


### Account Lifecycle & Recovery Logic

- ✔ Use account A's reset token to reset account B — *token bound to the requesting account*
- ✔ Reuse a reset token after it has been consumed — *replay returned 410*
- ✔ Use a reset token after its stated lifetime — *expired at 30 minutes as documented*
- ✕ Poison the reset link through the Host or X-Forwarded-Host header — *reset link used Host: attacker.example*
- ✔ Change the account email without verifying the new address — *new address inert until confirmed*
- ✔ Invite a user with a role higher than your own — *role capped at the inviter's own*



### Commerce Pricing, Discounts & Cart Integrity

- ✕ Submit a negative or zero quantity and check whether the total reverses — *quantity=-1 accepted; order total became -€42.00*
- ✔ Change the unit price in the request and see whether the server honours it — *server recomputed from catalogue*
- ✕ Apply the same coupon more than once and to ineligible items — *WELCOME10 applied on two consecutive orders*
- — Combine discounts that the interface allows only one at a time — *no gift-card instrument in the staging tenant*
- ✔ Buy more stock than exists by racing the checkout — *20 concurrent checkouts, stock stayed at 0*
- ✔ Refund more than was paid, or refund twice — *second refund rejected with 409*



### Financial Limits, Rate Limits & Abuse Resistance

- · Exceed a per-user limit by sending concurrent requests — *no money movement in the staging environment*
- · Raise your own limit through a request parameter — *no money movement in the staging environment*
- · Send a negative amount to reverse the direction of a transfer — *no money movement in the staging environment*
- · Move funds between currencies at the wrong rate — *no money movement in the staging environment*
- · Turn a timeout into a double spend — *no money movement in the staging environment*
- · Reset the free tier by rotating identifiers — *single-tenant deployment, no free tier*



### Multi-Tenant Isolation & Workflow State

- ✔ Read another tenant's object by changing only its identifier — *cross-tenant id returned 404*
- ✔ Supply another tenant's identifier in a header, path or JWT claim — *tenant derived from session only*
- — Run an export or report that includes another tenant's rows — *export queue disabled in staging*
- ✔ Point a webhook at yourself and replay a signed delivery — *duplicate delivery ignored, signature verified*
- ✔ Read another tenant's background-job result — *job scoped to the polling tenant*
- ✔ Skip a required workflow step (approval, KYC, payment) — *out-of-order transition rejected*





---

## 5e. Federation Review

The federation configuration was reviewed against 14 protocol requirements across SAML, OAuth and OIDC handling. 6 requirement(s) are not met in OAuth 2.0 and OpenID Connect and SAML 2.0 and SSO edge; 5 need an active check and are marked as such rather than assumed. Each finding names the norm it violates so the fix is unambiguous.

| control | protocol | result | observed |
|---|---|---|---|
| SAML response signature does not cover the assertion | saml | fails | The Response is signed, but 1 of 1 Assertion element(s) carry no <ds:Signature>. NameID observed: alice.chen@acme-corp.example |
| Audience restriction declared | saml | pass | Audience in the assertion: urn:acme:portal. Confirm the SP compares this value and rejects mismatches. |
| Assertion is bound to a single recipient | saml | pass | Destination=(absent); Recipient=https://portal.acme-corp.example/saml/acs |
| Assertion carries replay protections | saml | pass | NotOnOrAfter=2026-01-12T10:05:00Z; InResponseTo=_f1c2a9; OneTimeUse=no |
| Redirect URI is fully qualified | oauth | verify | redirect_uri=https://portal.acme-corp.example/callback looks well formed; exact-match enforcement was not observable passively — confirm with an active probe using a modified path and host. |
| Public client without PKCE | oauth | fails | response_type=code with no code_challenge in the request. |
| State parameter present | oauth | verify | state=k29fj3… observed in the request; its uniqueness and server-side binding need an active replay check. |
| OIDC nonce present | oidc | verify | nonce=7d1c8ab4e2… present; the ID token must be checked for the same value. |
| IdP signing certificate exposed in metadata | sso | verify | 1 certificate(s) published for https://idp.acme-corp.example/metadata. Certificate roll-over is the operative risk: confirm the SP pins a specific key and treats an unknown signer as fatal. |
| IdP metadata does not require signed assertions | sso | fails | WantAssertionsSigned was absent or false in the supplied metadata. |
| Client secret present in a supplied configuration | sso | fails | The client registration JSON contains a client_secret value. |
| PKCE not required for the registered client | oidc | fails | The client registration disables PKCE. |
| Device authorisation grant enabled | oauth | fails | Device grant is listed in the client's allowed grants. |
| Trusted domains enumerated for takeover review | sso | verify | Domains referenced by the provided metadata: idp.acme-corp.example. Verify MX/NS delegation and that no trusted domain resolves to a claimable cloud resource; that check needs DNS lookups, so it is left explicit rather than assumed. |




---

## 5f. Session & Token Review

5 token defect(s) were proven; the most serious is “Token signed with a guessable secret” (critical). The signing secret was recovered offline. 3 control(s) require a live replay and are listed rather than assumed.

| control | result | observed |
|---|---|---|
| Symmetric signing algorithm in use | verify | alg=HS256. Verify the verifier pins the algorithm and never accepts a public key as an HMAC secret (the RS256→HS256 confusion). |
| Token signed with a guessable secret | fails | Recovered from the supplied dictionary: 'acme-portal-2024' (16 chars). Re-signing the token with it reproduces a valid signature, and an arbitrary claim set validates identically. |
| Access token lives longer than a day | fails | exp is 7 day(s) in the future. |
| No revocation handle in the token | fails | Neither jti nor sid is present in the claims. |
| Token has no audience claim | fails | No aud claim present. |
| Token lacks issued-at / not-before claims | verify | Present claims: email, exp, iat, role, sub, tenant |
| Authorisation claims read from the token | verify | Carries role, tenant, sub. If the server trusts these without a fresh lookup, a forged or replayed token escalates silently — test it with `hornet authz` using two tokens. |
| Personal data readable in the token | fails | Claims include: email |



**Demonstrated consequence:** the token was re-signed with the recovered secret and the
`role` claim changed from `user` to `admin`; the forged
token validates identically.




---

## 5g. Active Web Probes

1 web injection point(s) were confirmed by differential proof across 5 parameter test(s); 0 remain suspected and need manual confirmation.

| probe | result | target | detail |
|---|---|---|---|
| sqli | confirmed | `https://shop.acme.example/product?category=books` | category (single-quote string): true/false payloads diverge reproducibly |

| traversal | clean | `https://shop.acme.example/download?file=terms.pdf` | file: all traversal payloads rejected with 404 |
| xss | clean | `https://shop.acme.example/search?q=shoes` | q: reflected but encoded (html-context) |
| redirect | clean | `https://portal.acme.example/login?next=/dashboard` | next: only relative paths accepted |




---

## 5h. Delivery Trend

Compared with the run on 2026-12-12, 1 finding is no longer reproducible; 1 finding dropped in severity.


Risk score moved from 36 to 25 (improving).



| change | before | after | finding |
|---|---|---|---|
| less severe | medium | low | Missing HTTP security headers |
| not reproducible | critical | — | Exposed Redis instance on 6379 |




---

## 5i. Reachability Proof

1 finding(s) were proven reachable; 1 canary(s) did not fire and are recorded as unproven rather than assumed.

| state | kind | evidence |
|---|---|---|
| proven | ssrf | A GET request carrying label hornet-ssrf-9c41f0d2a7be arrived from 203.0.113.10 4s after the canary was issued (path /canary/ssrf/hornet-ssrf-9c41f0d2a7be). This is an observed fetch, not a reflection. |
| inconclusive | xxe | No labelled request arrived within 300s. The parser may resolve entities without fetching, or egress from that segment may be blocked. |




---

## 6. Remediation Roadmap

Ordered by risk, then by how much work the fix is. "Effort" is a real estimate, not a number
invented to fill a column.

| # | Severity | What to fix | Where | Effort | Likely owner |
|---|---|---|---|---|---|
| 1 | CRITICAL | Unauthenticated Redis exposed to the internet | `203.0.113.24:6379` | One sprint | Infrastructure / platform |
| 2 | CRITICAL | Negative quantity accepted, reversing the order total | `Commerce Pricing, Discounts & Cart Integrity — Submit a negative or zero quantity and check whether the total reverses` | One sprint | Security team |
| 3 | CRITICAL | SAML response signature does not cover the assertion | `SAML federation` | One sprint | Security team |
| 4 | HIGH | CORS reflects arbitrary origins with credentials | `https://api.acme-corp.example/v2/profile` | Under an hour | Infrastructure / platform |
| 5 | HIGH | Password reset link built from an attacker-controlled host header | `Account Lifecycle & Recovery Logic — Poison the reset link through the Host or X-Forwarded-Host header` | Under an hour | Infrastructure / platform |
| 6 | HIGH | SQL injection in product category filter | `https://www.acme-corp.example/shop?cat=12` | One sprint | Application engineering |
| 7 | HIGH | Privilege boundary not enforced (vertical escalation) | `GET https://portal.acme-corp.example/admin/users` | One sprint | Application engineering |
| 8 | HIGH | Object-level authorisation missing (IDOR) | `GET https://portal.acme-corp.example/api/invoices/4112` | One sprint | Application engineering |
| 9 | HIGH | Single-use coupon reusable or replayable | `Commerce Pricing, Discounts & Cart Integrity — Apply the same coupon more than once and to ineligible items` | One sprint | Security team |
| 10 | HIGH | SQL injection in parameter 'category' | `https://shop.acme.example/product?category=books` | One sprint | Application engineering |
| 11 | HIGH | Public client without PKCE | `OAUTH federation` | One sprint | Application engineering |
| 12 | HIGH | IdP metadata does not require signed assertions | `SSO federation` | One sprint | Security team |
| 13 | HIGH | Client secret present in a supplied configuration | `SSO federation` | One sprint | Security team |
| 14 | HIGH | PKCE not required for the registered client | `OIDC federation` | One sprint | Security team |
| 15 | MEDIUM | CVE-2021-41773: Apache path traversal (version match) | `203.0.113.10:8080` | Under an hour | IT operations / patch management |
| 16 | MEDIUM | Dangling CNAME: legacy.acme-corp.example | `legacy.acme-corp.example` | Next maintenance window | Infrastructure / platform |
| 17 | MEDIUM | Device authorisation grant enabled | `OAUTH federation` | Next maintenance window | Application engineering |
| 18 | LOW | Missing HTTP security headers | `https://www.acme-corp.example` | Under an hour | Infrastructure / platform |
| 19 | INFO | 14 subdomains disclosed via certificate transparency | `—` | Next maintenance window | Infrastructure / platform |



### Within 24 hours
- **Unauthenticated Redis exposed to the internet** (203.0.113.24:6379) — Bind Redis to 127.0.0.1 or a private interface, set a strong `requirepass`, disable `CONFIG`/`MODULE`, and block 6379 at the edge.
- **Negative quantity accepted, reversing the order total** (Commerce Pricing, Discounts & Cart Integrity — Submit a negative or zero quantity and check whether the total reverses) — Validate quantity as an integer within 1..stock_limit before any arithmetic, and store money as integer minor units so a sign error cannot silently invert a total.
- **SAML response signature does not cover the assertion** (SAML federation) — 

### Within 7 days
- **SQL injection in product category filter** (https://www.acme-corp.example/shop?cat=12) — Replace string concatenation with parameterised statements in `CatalogController::filter()`, disable verbose SQL errors, and add a regression test with a malicious `cat` value.
- **CORS reflects arbitrary origins with credentials** (https://api.acme-corp.example/v2/profile) — Replace origin reflection with a strict allowlist and never combine wildcards with credentials.
- **Privilege boundary not enforced (vertical escalation)** (GET https://portal.acme-corp.example/admin/users) — Enforce the authorisation decision on the server for every request, keyed on the authenticated subject and the object's owner — not on the UI hiding the button. Write a regression test for the exact identity pair below.
- **Object-level authorisation missing (IDOR)** (GET https://portal.acme-corp.example/api/invoices/4112) — Enforce the authorisation decision on the server for every request, keyed on the authenticated subject and the object's owner — not on the UI hiding the button. Write a regression test for the exact identity pair below.
- **Password reset link built from an attacker-controlled host header** (Account Lifecycle & Recovery Logic — Poison the reset link through the Host or X-Forwarded-Host header) — Build absolute URLs from a configured base URL; otherwise validate Host against an allow-list and disable X-Forwarded-Host trust at the edge.
- **Single-use coupon reusable or replayable** (Commerce Pricing, Discounts & Cart Integrity — Apply the same coupon more than once and to ineligible items) — Mark redemption atomically in the same transaction that creates the order (UPDATE ... WHERE redeemed_at IS NULL), never with a read-then-write pair.
- **SQL injection in parameter 'category'** (https://shop.acme.example/product?category=books) — Use parameterised queries for every value; never concatenate input into SQL. Add a least-privilege database account, and keep database errors out of responses.
- **Public client without PKCE** (OAUTH federation) — 

### Within 30 days
- **CVE-2021-41773: Apache path traversal (version match)** (203.0.113.10:8080) — Upgrade httpd to 2.4.51 or later; verify with `httpd -v` and retest.
- **Dangling CNAME: legacy.acme-corp.example** (legacy.acme-corp.example) — Remove the DNS record or re-claim the resource, and add CNAME hygiene checks to the deployment pipeline.
- **Device authorisation grant enabled** (OAUTH federation) — 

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

*Generated by Hornet 2.0 · Hornet Security · CONFIDENTIAL*
*Analysis source: offline-analyst+skills-pack*
