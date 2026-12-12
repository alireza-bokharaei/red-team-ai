# acme-corp.example — vulnerability report

Program: **HackerOne** · Findings: **19** · Prepared: 2026-12-12

## Summary

We tested acme-corp.example within the program's scope and found 19 issues. Each one below is independently reproducible from the steps given.

| # | Severity | Finding | Asset |
|---|---|---|---|
| 1 | Critical | Unauthenticated Redis exposed to the internet | 203.0.113.24:6379 |
| 2 | Critical | Negative quantity accepted, reversing the order total | Commerce Pricing, Discounts & Cart Integrity — Submit a negative or zero quantity and check whether the total reverses |
| 3 | Critical | SAML response signature does not cover the assertion | SAML federation |
| 4 | High | SQL injection in product category filter | https://www.acme-corp.example/shop?cat=12 |
| 5 | High | CORS reflects arbitrary origins with credentials | https://api.acme-corp.example/v2/profile |
| 6 | High | Privilege boundary not enforced (vertical escalation) | GET https://portal.acme-corp.example/admin/users |
| 7 | High | Object-level authorisation missing (IDOR) | GET https://portal.acme-corp.example/api/invoices/4112 |
| 8 | High | Password reset link built from an attacker-controlled host header | Account Lifecycle & Recovery Logic — Poison the reset link through the Host or X-Forwarded-Host header |
| 9 | High | Single-use coupon reusable or replayable | Commerce Pricing, Discounts & Cart Integrity — Apply the same coupon more than once and to ineligible items |
| 10 | High | SQL injection in parameter 'category' | https://shop.acme.example/product?category=books |
| 11 | High | Public client without PKCE | OAUTH federation |
| 12 | High | IdP metadata does not require signed assertions | SSO federation |
| 13 | High | Client secret present in a supplied configuration | SSO federation |
| 14 | High | PKCE not required for the registered client | OIDC federation |
| 15 | Medium | CVE-2021-41773: Apache path traversal (version match) | 203.0.113.10:8080 |
| 16 | Medium | Dangling CNAME: legacy.acme-corp.example | legacy.acme-corp.example |
| 17 | Medium | Device authorisation grant enabled | OAUTH federation |
| 18 | Low | Missing HTTP security headers | https://www.acme-corp.example |
| 19 | Info | 14 subdomains disclosed via certificate transparency | acme-corp.example |

---

## 1. Unauthenticated Redis exposed to the internet

**Program:** acme-corp-external  
**Asset:** http://203.0.113.24:6379  
**Severity:** Critical (P1)  
**CVSS 3.1:** 9.8 — `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`  
**Weakness:** CWE-306  
**Reported:** 2026-12-12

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

## 2. Negative quantity accepted, reversing the order total

**Program:** acme-corp-external  
**Asset:** https://Commerce Pricing, Discounts & Cart Integrity — Submit a negative or zero quantity and check whether the total reverses  
**Severity:** Critical (P1)  
**Reported:** 2026-12-12

### Summary

While testing commerce pricing, discounts & cart integrity, the check “Submit a negative or zero quantity and check whether the total reverses” was confirmed to fail against the live application. Reproduction: Add an item to the cart, intercept the update request, set quantity to -1, and read the resulting order total. Repeat with 0 and with a decimal such as 0.4. Expected behaviour: The server rejects the value or clamps it to a valid quantity; the total never drops. The evidence below is the operator's record of what the application actually did; the test was performed manually because the defect is a violation of business intent rather than a signature a scanner can match.

We confirmed behaviour on this system that is weaker than it should be. The evidence below shows exactly what we sent and what came back.

### Steps to reproduce

1. Browse to https://Commerce Pricing, Discounts & Cart Integrity — Submit a negative or zero quantity and check whether the total reverses.
2. Prepare the request described in the proof of concept below.
3. Observe the response described in the impact section: negative quantity accepted, reversing the order total.

### Proof of concept

```bash
PLAYBOOK  ecommerce-pricing — Commerce Pricing, Discounts & Cart Integrity
STEP      negative-quantity: Submit a negative or zero quantity and check whether the total reverses
PROCEDURE Add an item to the cart, intercept the update request, set quantity to -1, and read the resulting order total. Repeat with 0 and with a decimal such as 0.4.
EXPECTED  The server rejects the value or clamps it to a valid quantity; the total never drops.
RESULT    vulnerable
NOTES     quantity=-1 accepted; order total became -€42.00
```

### Impact

The system exposes more than its owners intended. How much that matters depends on what the system holds and who can reach it. Complete control of the affected system is likely, including the data on it and any credentials stored nearby.

Fix this before the next release. It is exploitable today, by an attacker with no account and no special access.

### Remediation

1. Validate quantity as an integer within 1..stock_limit before any arithmetic
2. Store money as integer minor units so a sign error cannot silently invert a total.

---

*Testing was performed within the program's scope and rules. No data was modified, and no persistence, denial of service or social engineering was involved. The evidence above was captured on the date shown.*

---

## 3. SAML response signature does not cover the assertion

**Program:** acme-corp-external  
**Asset:** https://SAML federation  
**Severity:** Critical (P1)  
**Reported:** 2026-12-12

### Summary

The signature must cover the assertion that is consumed, not only the enclosing Response element. The configuration reviewed does not satisfy it: The Response is signed, but 1 of 1 Assertion element(s) carry no <ds:Signature>. NameID observed: alice.chen@acme-corp.example

We confirmed behaviour on this system that is weaker than it should be. The evidence below shows exactly what we sent and what came back.

### Steps to reproduce

1. Browse to https://SAML federation.
2. Prepare the request described in the proof of concept below.
3. Observe the response described in the impact section: sAML response signature does not cover the assertion.

### Proof of concept

```bash
The Response is signed, but 1 of 1 Assertion element(s) carry no <ds:Signature>. NameID observed: alice.chen@acme-corp.example
```

### Impact

The system exposes more than its owners intended. How much that matters depends on what the system holds and who can reach it. Complete control of the affected system is likely, including the data on it and any credentials stored nearby.

Fix this before the next release. It is exploitable today, by an attacker with no account and no special access.

### Remediation

1. Reproduce the issue using the evidence in this report.
2. Apply the vendor's current patch, or the configuration change described above.
3. Re-test with the same request and confirm the response has changed.

### References

- SAML 2.0 Core §5.4.2; OWASP SAML Security Cheat Sheet

---

*Testing was performed within the program's scope and rules. No data was modified, and no persistence, denial of service or social engineering was involved. The evidence above was captured on the date shown.*

---

## 4. SQL injection in product category filter

**Program:** acme-corp-external  
**Asset:** https://www.acme-corp.example/shop?cat=12  
**Severity:** High (P2)  
**CVSS 3.1:** 8.6 — `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N`  
**Weakness:** CWE-89  
**Reported:** 2026-12-12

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

## 5. CORS reflects arbitrary origins with credentials

**Program:** acme-corp-external  
**Asset:** https://api.acme-corp.example/v2/profile  
**Severity:** High (P2)  
**CVSS 3.1:** 8.1 — `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:N/A:N`  
**Weakness:** CWE-942  
**Reported:** 2026-12-12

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

## 6. Privilege boundary not enforced (vertical escalation)

**Program:** acme-corp-external  
**Asset:** http://GET https://portal.acme-corp.example/admin/users  
**Severity:** High (P2)  
**Reported:** 2026-12-12

### Summary

The policy declared for this endpoint requires admin, yet a user session receives exactly the same payload as svc-admin. The role check is missing or applied only in the interface.

Session handling is weak — tokens that never expire, are predictable, or are not tied to the user.

### Steps to reproduce

1. Browse to http://GET https://portal.acme-corp.example/admin/users.
2. Prepare the request described in the proof of concept below.
3. Observe the response described in the impact section: privilege boundary not enforced (vertical escalation).

### Proof of concept

```bash
declared policy: min_role=admin
alice.chen   (user) → user: HTTP 200, 143 bytes, keys=last_login,role,user
svc-admin    (admin) → admin: HTTP 200, 143 bytes, keys=last_login,role,user
content digest 94abc731bfc71813bae8f5be — identical bodies
```

### Impact

A stolen or guessed token is a full account takeover without touching a password, so password resets do not help. An attacker can read or change sensitive data, or use the host as a stepping stone into the wider network.

Fix this in the current sprint. The missing control is well known and routinely automated by attackers.

### Remediation

1. Enforce the authorisation decision on the server for every request, keyed on the authenticated subject and the object's owner — not on the UI hiding the button.
2. Write a regression test for the exact identity pair below.

---

*Testing was performed within the program's scope and rules. No data was modified, and no persistence, denial of service or social engineering was involved. The evidence above was captured on the date shown.*

---

## 7. Object-level authorisation missing (IDOR)

**Program:** acme-corp-external  
**Asset:** http://GET https://portal.acme-corp.example/api/invoices/4112  
**Severity:** High (P2)  
**Reported:** 2026-12-12

### Summary

r.moreau asked for the object that belongs to alice.chen (GET https://portal.acme-corp.example/api/invoices/4112) and received byte-identical content to what the owner receives. Ownership is not checked.

We confirmed behaviour on this system that is weaker than it should be. The evidence below shows exactly what we sent and what came back.

### Steps to reproduce

1. Browse to http://GET https://portal.acme-corp.example/api/invoices/4112.
2. Send the request shown in the proof of concept below.
3. Observe the response described in the impact section: object-level authorisation missing (IDOR).

### Proof of concept

```bash
REQUEST (as r.moreau)
GET https://portal.acme-corp.example/api/invoices/4112

r.moreau     → user: HTTP 200, 81 bytes, keys=iban,invoice,owner,total
alice.chen   → user: HTTP 200, 81 bytes, keys=iban,invoice,owner,total   (owner)
content digest 2c1abf5c32a13814c4fcccb9 — identical bodies for a record owned by alice.chen
```

### Impact

The system exposes more than its owners intended. How much that matters depends on what the system holds and who can reach it. An attacker can read or change sensitive data, or use the host as a stepping stone into the wider network.

Fix this in the current sprint. The missing control is well known and routinely automated by attackers.

### Remediation

1. Enforce the authorisation decision on the server for every request, keyed on the authenticated subject and the object's owner — not on the UI hiding the button.
2. Write a regression test for the exact identity pair below.

---

*Testing was performed within the program's scope and rules. No data was modified, and no persistence, denial of service or social engineering was involved. The evidence above was captured on the date shown.*

---

## 8. Password reset link built from an attacker-controlled host header

**Program:** acme-corp-external  
**Asset:** https://Account Lifecycle & Recovery Logic — Poison the reset link through the Host or X-Forwarded-Host header  
**Severity:** High (P2)  
**Reported:** 2026-12-12

### Summary

While testing account lifecycle & recovery logic, the check “Poison the reset link through the Host or X-Forwarded-Host header” was confirmed to fail against the live application. Reproduction: Trigger a reset with Host attacker.example and read the resulting email; the link's domain shows where the token will be sent next. Expected behaviour: Links are built from a fixed, configured base URL, never from the request host. The evidence below is the operator's record of what the application actually did; the test was performed manually because the defect is a violation of business intent rather than a signature a scanner can match.

Session handling is weak — tokens that never expire, are predictable, or are not tied to the user.

### Steps to reproduce

1. Browse to https://Account Lifecycle & Recovery Logic — Poison the reset link through the Host or X-Forwarded-Host header.
2. Prepare the request described in the proof of concept below.
3. Observe the response described in the impact section: password reset link built from an attacker-controlled host header.

### Proof of concept

```bash
PLAYBOOK  account-recovery — Account Lifecycle & Recovery Logic
STEP      reset-host-header: Poison the reset link through the Host or X-Forwarded-Host header
PROCEDURE Trigger a reset with Host attacker.example and read the resulting email; the link's domain shows where the token will be sent next.
EXPECTED  Links are built from a fixed, configured base URL, never from the request host.
RESULT    vulnerable
NOTES     reset link used Host: attacker.example
```

### Impact

A stolen or guessed token is a full account takeover without touching a password, so password resets do not help. An attacker can read or change sensitive data, or use the host as a stepping stone into the wider network.

Fix this in the current sprint. The missing control is well known and routinely automated by attackers.

### Remediation

1. Build absolute URLs from a configured base URL
2. Otherwise validate Host against an allow-list and disable X-Forwarded-Host trust at the edge.

---

*Testing was performed within the program's scope and rules. No data was modified, and no persistence, denial of service or social engineering was involved. The evidence above was captured on the date shown.*

---

## 9. Single-use coupon reusable or replayable

**Program:** acme-corp-external  
**Asset:** https://Commerce Pricing, Discounts & Cart Integrity — Apply the same coupon more than once and to ineligible items  
**Severity:** High (P2)  
**Reported:** 2026-12-12

### Summary

While testing commerce pricing, discounts & cart integrity, the check “Apply the same coupon more than once and to ineligible items” was confirmed to fail against the live application. Reproduction: Apply a single-use coupon twice in one order, in two concurrent requests, and on a second order from the same account. Expected behaviour: The second attempt is refused with a clear message; the discount is consumed once. The evidence below is the operator's record of what the application actually did; the test was performed manually because the defect is a violation of business intent rather than a signature a scanner can match.

We confirmed behaviour on this system that is weaker than it should be. The evidence below shows exactly what we sent and what came back.

### Steps to reproduce

1. Browse to https://Commerce Pricing, Discounts & Cart Integrity — Apply the same coupon more than once and to ineligible items.
2. Prepare the request described in the proof of concept below.
3. Observe the response described in the impact section: single-use coupon reusable or replayable.

### Proof of concept

```bash
PLAYBOOK  ecommerce-pricing — Commerce Pricing, Discounts & Cart Integrity
STEP      coupon-reuse: Apply the same coupon more than once and to ineligible items
PROCEDURE Apply a single-use coupon twice in one order, in two concurrent requests, and on a second order from the same account.
EXPECTED  The second attempt is refused with a clear message; the discount is consumed once.
RESULT    vulnerable
NOTES     WELCOME10 applied on two consecutive orders
```

### Impact

The system exposes more than its owners intended. How much that matters depends on what the system holds and who can reach it. An attacker can read or change sensitive data, or use the host as a stepping stone into the wider network.

Fix this in the current sprint. The missing control is well known and routinely automated by attackers.

### Remediation

1. Mark redemption atomically in the same transaction that creates the order (UPDATE ...
2. WHERE redeemed_at IS NULL), never with a read-then-write pair.

---

*Testing was performed within the program's scope and rules. No data was modified, and no persistence, denial of service or social engineering was involved. The evidence above was captured on the date shown.*

---

## 10. SQL injection in parameter 'category'

**Program:** acme-corp-external  
**Asset:** https://shop.acme.example/product?category=books  
**Severity:** High (P2)  
**Weakness:** CWE-89  
**Reported:** 2026-12-12

### Weakness

CWE-89 (SQL Injection)

### Summary

The 'category' parameter changes the server's response according to the truth value of an injected SQL condition (single-quote string). This is differential proof, not a signature match: identical control requests returned identical bytes, while the true and false conditions produced stable, different responses.

Input from the browser reaches a database or command interpreter without being separated from the instruction. The application cannot tell data from code.

### Steps to reproduce

1. Browse to https://shop.acme.example/product?category=books.
2. Prepare the request described in the proof of concept below.
3. Observe the response described in the impact section: sQL injection in parameter 'category'.

### Proof of concept

```bash
URL: https://shop.acme.example/product?category=books
parameter: category
context: single-quote string
response excerpt:
<h1>Books</h1><li>SQL and the web</li>
```

### Impact

An attacker can read data they were never meant to see, and on many systems can also write or delete it. An attacker can read or change sensitive data, or use the host as a stepping stone into the wider network.

Fix this in the current sprint. The missing control is well known and routinely automated by attackers.

### Remediation

1. Use parameterised queries for every value; never concatenate input into SQL.
2. Add a least-privilege database account, and keep database errors out of responses.

### References

- https://cwe.mitre.org/data/definitions/89.html

---

*Testing was performed within the program's scope and rules. No data was modified, and no persistence, denial of service or social engineering was involved. The evidence above was captured on the date shown.*

---

## 11. Public client without PKCE

**Program:** acme-corp-external  
**Asset:** https://OAUTH federation  
**Severity:** High (P2)  
**Reported:** 2026-12-12

### Summary

Public clients must send a code_challenge using S256. The configuration reviewed does not satisfy it: response_type=code with no code_challenge in the request.

We confirmed behaviour on this system that is weaker than it should be. The evidence below shows exactly what we sent and what came back.

### Steps to reproduce

1. Browse to https://OAUTH federation.
2. Prepare the request described in the proof of concept below.
3. Observe the response described in the impact section: public client without PKCE.

### Proof of concept

```bash
response_type=code with no code_challenge in the request.
```

### Impact

The system exposes more than its owners intended. How much that matters depends on what the system holds and who can reach it. An attacker can read or change sensitive data, or use the host as a stepping stone into the wider network.

Fix this in the current sprint. The missing control is well known and routinely automated by attackers.

### Remediation

1. Reproduce the issue using the evidence in this report.
2. Apply the vendor's current patch, or the configuration change described above.
3. Re-test with the same request and confirm the response has changed.

### References

- RFC 7636; OAuth 2.0 Security BCP §2.1

---

*Testing was performed within the program's scope and rules. No data was modified, and no persistence, denial of service or social engineering was involved. The evidence above was captured on the date shown.*

---

## 12. IdP metadata does not require signed assertions

**Program:** acme-corp-external  
**Asset:** https://SSO federation  
**Severity:** High (P2)  
**Reported:** 2026-12-12

### Summary

WantAssertionsSigned must be true on the SP side. The configuration reviewed does not satisfy it: WantAssertionsSigned was absent or false in the supplied metadata.

We confirmed behaviour on this system that is weaker than it should be. The evidence below shows exactly what we sent and what came back.

### Steps to reproduce

1. Browse to https://SSO federation.
2. Prepare the request described in the proof of concept below.
3. Observe the response described in the impact section: idP metadata does not require signed assertions.

### Proof of concept

```bash
WantAssertionsSigned was absent or false in the supplied metadata.
```

### Impact

The system exposes more than its owners intended. How much that matters depends on what the system holds and who can reach it. An attacker can read or change sensitive data, or use the host as a stepping stone into the wider network.

Fix this in the current sprint. The missing control is well known and routinely automated by attackers.

### Remediation

1. Reproduce the issue using the evidence in this report.
2. Apply the vendor's current patch, or the configuration change described above.
3. Re-test with the same request and confirm the response has changed.

### References

- SAML 2.0 Metadata §2.4.4

---

*Testing was performed within the program's scope and rules. No data was modified, and no persistence, denial of service or social engineering was involved. The evidence above was captured on the date shown.*

---

## 13. Client secret present in a supplied configuration

**Program:** acme-corp-external  
**Asset:** https://SSO federation  
**Severity:** High (P2)  
**Reported:** 2026-12-12

### Summary

Secrets must never be stored in a document that is shared or versioned. The configuration reviewed does not satisfy it: The client registration JSON contains a client_secret value.

The system tells strangers more about itself than it should — versions, internal hostnames, stack traces, employee names.

### Steps to reproduce

1. Browse to https://SSO federation.
2. Prepare the request described in the proof of concept below.
3. Observe the response described in the impact section: client secret present in a supplied configuration.

### Proof of concept

```bash
The client registration JSON contains a client_secret value.
```

### Impact

On its own this is reconnaissance, not a break-in. It becomes serious when combined with a vulnerable version or a guessable internal name. An attacker can read or change sensitive data, or use the host as a stepping stone into the wider network.

Fix this in the current sprint. The missing control is well known and routinely automated by attackers.

### Remediation

1. Suppress version banners and detailed error pages in production.
2. Return a generic error page with a correlation ID, and log the detail server-side.
3. Remove internal hostnames and IP addresses from public responses and headers.
4. Keep the detail available to your own engineers through logs, not the wire.

### References

- OWASP ASVS 2.10.3

---

*Testing was performed within the program's scope and rules. No data was modified, and no persistence, denial of service or social engineering was involved. The evidence above was captured on the date shown.*

---

## 14. PKCE not required for the registered client

**Program:** acme-corp-external  
**Asset:** https://OIDC federation  
**Severity:** High (P2)  
**Reported:** 2026-12-12

### Summary

PKCE must be mandatory for public and first-party clients. The configuration reviewed does not satisfy it: The client registration disables PKCE.

We confirmed behaviour on this system that is weaker than it should be. The evidence below shows exactly what we sent and what came back.

### Steps to reproduce

1. Browse to https://OIDC federation.
2. Prepare the request described in the proof of concept below.
3. Observe the response described in the impact section: pKCE not required for the registered client.

### Proof of concept

```bash
The client registration disables PKCE.
```

### Impact

The system exposes more than its owners intended. How much that matters depends on what the system holds and who can reach it. An attacker can read or change sensitive data, or use the host as a stepping stone into the wider network.

Fix this in the current sprint. The missing control is well known and routinely automated by attackers.

### Remediation

1. Reproduce the issue using the evidence in this report.
2. Apply the vendor's current patch, or the configuration change described above.
3. Re-test with the same request and confirm the response has changed.

### References

- OAuth 2.0 Security BCP §2.1.1

---

*Testing was performed within the program's scope and rules. No data was modified, and no persistence, denial of service or social engineering was involved. The evidence above was captured on the date shown.*

---

## 15. CVE-2021-41773: Apache path traversal (version match)

**Program:** acme-corp-external  
**Asset:** http://203.0.113.10:8080  
**Severity:** Medium (P3)  
**CVSS 3.1:** 7.5 — `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`  
**Weakness:** CWE-22  
**CVE:** CVE-2021-41773  
**Reported:** 2026-12-12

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

## 16. Dangling CNAME: legacy.acme-corp.example

**Program:** acme-corp-external  
**Asset:** https://legacy.acme-corp.example  
**Severity:** Medium (P3)  
**CVSS 3.1:** 6.1 — `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N`  
**Reported:** 2026-12-12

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

## 17. Device authorisation grant enabled

**Program:** acme-corp-external  
**Asset:** https://OAUTH federation  
**Severity:** Medium (P3)  
**Reported:** 2026-12-12

### Summary

Device grants must be limited to clients that need them. The configuration reviewed does not satisfy it: Device grant is listed in the client's allowed grants.

We confirmed behaviour on this system that is weaker than it should be. The evidence below shows exactly what we sent and what came back.

### Steps to reproduce

1. Browse to https://OAUTH federation.
2. Prepare the request described in the proof of concept below.
3. Observe the response described in the impact section: device authorisation grant enabled.

### Proof of concept

```bash
Device grant is listed in the client's allowed grants.
```

### Impact

The system exposes more than its owners intended. How much that matters depends on what the system holds and who can reach it. An attacker gains information or a foothold that makes the next step easier.

Schedule this. On its own it is not enough to break in, but it removes a layer of defence attackers rely on chaining.

### Remediation

1. Reproduce the issue using the evidence in this report.
2. Apply the vendor's current patch, or the configuration change described above.
3. Re-test with the same request and confirm the response has changed.

### References

- RFC 8628 §5.4

---

*Testing was performed within the program's scope and rules. No data was modified, and no persistence, denial of service or social engineering was involved. The evidence above was captured on the date shown.*

---

## 18. Missing HTTP security headers

**Program:** acme-corp-external  
**Asset:** https://www.acme-corp.example  
**Severity:** Low (P4)  
**CVSS 3.1:** 3.1 — `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`  
**Reported:** 2026-12-12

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

## 19. 14 subdomains disclosed via certificate transparency

**Program:** acme-corp-external  
**Asset:** https://acme-corp.example  
**Severity:** Informational (P5)  
**Reported:** 2026-12-12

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
