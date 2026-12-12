# Privilege boundary not enforced (vertical escalation)

**Program:** acme-corp-external  
**Asset:** http://GET https://portal.acme-corp.example/admin/users  
**Severity:** High (P2)  
**Reported:** 2026-12-12

### Summary

The policy declared for this endpoint requires admin, yet a user session receives exactly the same payload as svc-admin. The role check is missing or applied only in the interface.

Session handling is weak — tokens that never expire, are predictable, or are not tied to the user.

### Steps to reproduce

1. Browse to http://GET https://portal.acme-corp.example/admin/users.
2. Prepare the request described in the proof of concept below.
3. Observe the response described in the impact section: privilege boundary not enforced (vertical escalation).

### Proof of concept

```bash
declared policy: min_role=admin
alice.chen   (user) → user: HTTP 200, 143 bytes, keys=last_login,role,user
svc-admin    (admin) → admin: HTTP 200, 143 bytes, keys=last_login,role,user
content digest 94abc731bfc71813bae8f5be — identical bodies
```

### Impact

A stolen or guessed token is a full account takeover without touching a password, so password resets do not help. An attacker can read or change sensitive data, or use the host as a stepping stone into the wider network.

Fix this in the current sprint. The missing control is well known and routinely automated by attackers.

### Remediation

1. Enforce the authorisation decision on the server for every request, keyed on the authenticated subject and the object's owner — not on the UI hiding the button.
2. Write a regression test for the exact identity pair below.

---

*Testing was performed within the program's scope and rules. No data was modified, and no persistence, denial of service or social engineering was involved. The evidence above was captured on the date shown.*
