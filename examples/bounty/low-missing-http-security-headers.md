# Missing HTTP security headers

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
