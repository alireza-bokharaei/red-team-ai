# SQL injection in parameter 'category'

**Program:** acme-corp-external  
**Asset:** https://shop.acme.example/product?category=books  
**Severity:** High (P2)  
**Weakness:** CWE-89  
**Reported:** 2026-12-12

### Weakness

CWE-89 (SQL Injection)

### Summary

The 'category' parameter changes the server's response according to the truth value of an injected SQL condition (single-quote string). This is differential proof, not a signature match: identical control requests returned identical bytes, while the true and false conditions produced stable, different responses.

Input from the browser reaches a database or command interpreter without being separated from the instruction. The application cannot tell data from code.

### Steps to reproduce

1. Browse to https://shop.acme.example/product?category=books.
2. Prepare the request described in the proof of concept below.
3. Observe the response described in the impact section: sQL injection in parameter 'category'.

### Proof of concept

```bash
URL: https://shop.acme.example/product?category=books
parameter: category
context: single-quote string
response excerpt:
<h1>Books</h1><li>SQL and the web</li>
```

### Impact

An attacker can read data they were never meant to see, and on many systems can also write or delete it. An attacker can read or change sensitive data, or use the host as a stepping stone into the wider network.

Fix this in the current sprint. The missing control is well known and routinely automated by attackers.

### Remediation

1. Use parameterised queries for every value; never concatenate input into SQL.
2. Add a least-privilege database account, and keep database errors out of responses.

### References

- https://cwe.mitre.org/data/definitions/89.html

---

*Testing was performed within the program's scope and rules. No data was modified, and no persistence, denial of service or social engineering was involved. The evidence above was captured on the date shown.*
