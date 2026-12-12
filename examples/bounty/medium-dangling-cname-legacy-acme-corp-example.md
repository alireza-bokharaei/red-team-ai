# Dangling CNAME: legacy.acme-corp.example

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
