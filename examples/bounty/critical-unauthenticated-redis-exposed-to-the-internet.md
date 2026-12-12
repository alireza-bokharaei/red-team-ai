# Unauthenticated Redis exposed to the internet

**Program:** acme-corp-external  
**Asset:** http://203.0.113.24:6379  
**Severity:** Critical (P1)  
**CVSS 3.1:** 9.8 — `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`  
**Weakness:** CWE-306  
**Reported:** 2026-12-12

### Weakness

CWE-306 (Missing Authentication for Critical Function)

### Summary

Redis accepts commands without authentication on a public interface. `PING` returned `PONG` and `CONFIG GET dir` was readable.

A database or cache is reachable from the network without a password. We sent one command and it answered.

### Steps to reproduce

1. Connect to the Redis instance on 203.0.113.24:6379 (TCP, no browser involved).
2. Prepare the request described in the proof of concept below.
3. Observe the response described in the impact section: unauthenticated Redis exposed to the internet.

### Proof of concept

```bash
redis-cli -h 203.0.113.24 ping
PONG

redis-cli -h 203.0.113.24 config get dir
1) "dir"
2) "/var/lib/redis"
```

### Impact

These services were built to trust the local machine, so they have no concept of an untrusted caller. An attacker reads everything in them, and often writes. Complete control of the affected system is likely, including the data on it and any credentials stored nearby.

Fix this before the next release. It is exploitable today, by an attacker with no account and no special access.

### Remediation

1. Bind Redis to 127.0.0.1 or a private interface, set a strong `requirepass`, disable `CONFIG`/`MODULE`
2. Block 6379 at the edge.

### References

- https://redis.io/docs/management/security/
- https://cwe.mitre.org/data/definitions/306.html

---

*Testing was performed within the program's scope and rules. No data was modified, and no persistence, denial of service or social engineering was involved. The evidence above was captured on the date shown.*
