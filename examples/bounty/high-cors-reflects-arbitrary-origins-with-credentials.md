# CORS reflects arbitrary origins with credentials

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
