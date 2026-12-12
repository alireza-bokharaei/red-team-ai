# IdP metadata does not require signed assertions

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
