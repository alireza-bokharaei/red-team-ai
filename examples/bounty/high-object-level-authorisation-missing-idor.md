# Object-level authorisation missing (IDOR)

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
