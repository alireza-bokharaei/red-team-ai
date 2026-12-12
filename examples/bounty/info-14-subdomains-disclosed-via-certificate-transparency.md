# 14 subdomains disclosed via certificate transparency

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
