# Client secret present in a supplied configuration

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
