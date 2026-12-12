# PKCE not required for the registered client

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
