# SQL injection in product category filter

**Program:** acme-corp-external  
**Asset:** https://www.acme-corp.example/shop?cat=12  
**Severity:** High (P2)  
**CVSS 3.1:** 8.6 — `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N`  
**Weakness:** CWE-89  
**Reported:** 2026-12-11

### Weakness

CWE-89 (SQL Injection)

### Summary

Appending a single quote to `cat` produced a MySQL syntax error; a boolean pair changed the response body by 1.8 KB with the same status.

Input from the browser reaches a database or command interpreter without being separated from the instruction. The application cannot tell data from code.

### Steps to reproduce

1. Browse to https://www.acme-corp.example/shop?cat=12.
2. Send the request shown in the proof of concept below.
3. Observe the response described in the impact section: sQL injection in product category filter.

### Proof of concept

```http
GET /shop?cat=12%27  -> 500
You have an error in your SQL syntax; check the manual ... near ''' at line 1

GET /shop?cat=12 AND 1=1  -> 200, 48213 bytes
GET /shop?cat=12 AND 1=2  -> 200, 46401 bytes
```

### Impact

An attacker can read data they were never meant to see, and on many systems can also write or delete it. An attacker can read or change sensitive data, or use the host as a stepping stone into the wider network.

Fix this in the current sprint. The missing control is well known and routinely automated by attackers.

### Remediation

1. Replace string concatenation with parameterised statements in `CatalogController::filter()`, disable verbose SQL errors
2. Add a regression test with a malicious `cat` value.

### References

- https://cwe.mitre.org/data/definitions/89.html

---

*Testing was performed within the program's scope and rules. No data was modified, and no persistence, denial of service or social engineering was involved. The evidence above was captured on the date shown.*
