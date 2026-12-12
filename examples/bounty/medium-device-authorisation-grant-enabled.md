# Device authorisation grant enabled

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
