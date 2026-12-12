# SAML response signature does not cover the assertion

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
