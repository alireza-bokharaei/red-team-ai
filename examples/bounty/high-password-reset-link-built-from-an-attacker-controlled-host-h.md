# Password reset link built from an attacker-controlled host header

**Program:** acme-corp-external  
**Asset:** https://Account Lifecycle & Recovery Logic — Poison the reset link through the Host or X-Forwarded-Host header  
**Severity:** High (P2)  
**Reported:** 2026-12-12

### Summary

While testing account lifecycle & recovery logic, the check “Poison the reset link through the Host or X-Forwarded-Host header” was confirmed to fail against the live application. Reproduction: Trigger a reset with Host attacker.example and read the resulting email; the link's domain shows where the token will be sent next. Expected behaviour: Links are built from a fixed, configured base URL, never from the request host. The evidence below is the operator's record of what the application actually did; the test was performed manually because the defect is a violation of business intent rather than a signature a scanner can match.

Session handling is weak — tokens that never expire, are predictable, or are not tied to the user.

### Steps to reproduce

1. Browse to https://Account Lifecycle & Recovery Logic — Poison the reset link through the Host or X-Forwarded-Host header.
2. Prepare the request described in the proof of concept below.
3. Observe the response described in the impact section: password reset link built from an attacker-controlled host header.

### Proof of concept

```bash
PLAYBOOK  account-recovery — Account Lifecycle & Recovery Logic
STEP      reset-host-header: Poison the reset link through the Host or X-Forwarded-Host header
PROCEDURE Trigger a reset with Host attacker.example and read the resulting email; the link's domain shows where the token will be sent next.
EXPECTED  Links are built from a fixed, configured base URL, never from the request host.
RESULT    vulnerable
NOTES     reset link used Host: attacker.example
```

### Impact

A stolen or guessed token is a full account takeover without touching a password, so password resets do not help. An attacker can read or change sensitive data, or use the host as a stepping stone into the wider network.

Fix this in the current sprint. The missing control is well known and routinely automated by attackers.

### Remediation

1. Build absolute URLs from a configured base URL
2. Otherwise validate Host against an allow-list and disable X-Forwarded-Host trust at the edge.

---

*Testing was performed within the program's scope and rules. No data was modified, and no persistence, denial of service or social engineering was involved. The evidence above was captured on the date shown.*
