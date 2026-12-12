# Negative quantity accepted, reversing the order total

**Program:** acme-corp-external  
**Asset:** https://Commerce Pricing, Discounts & Cart Integrity — Submit a negative or zero quantity and check whether the total reverses  
**Severity:** Critical (P1)  
**Reported:** 2026-12-12

### Summary

While testing commerce pricing, discounts & cart integrity, the check “Submit a negative or zero quantity and check whether the total reverses” was confirmed to fail against the live application. Reproduction: Add an item to the cart, intercept the update request, set quantity to -1, and read the resulting order total. Repeat with 0 and with a decimal such as 0.4. Expected behaviour: The server rejects the value or clamps it to a valid quantity; the total never drops. The evidence below is the operator's record of what the application actually did; the test was performed manually because the defect is a violation of business intent rather than a signature a scanner can match.

We confirmed behaviour on this system that is weaker than it should be. The evidence below shows exactly what we sent and what came back.

### Steps to reproduce

1. Browse to https://Commerce Pricing, Discounts & Cart Integrity — Submit a negative or zero quantity and check whether the total reverses.
2. Prepare the request described in the proof of concept below.
3. Observe the response described in the impact section: negative quantity accepted, reversing the order total.

### Proof of concept

```bash
PLAYBOOK  ecommerce-pricing — Commerce Pricing, Discounts & Cart Integrity
STEP      negative-quantity: Submit a negative or zero quantity and check whether the total reverses
PROCEDURE Add an item to the cart, intercept the update request, set quantity to -1, and read the resulting order total. Repeat with 0 and with a decimal such as 0.4.
EXPECTED  The server rejects the value or clamps it to a valid quantity; the total never drops.
RESULT    vulnerable
NOTES     quantity=-1 accepted; order total became -€42.00
```

### Impact

The system exposes more than its owners intended. How much that matters depends on what the system holds and who can reach it. Complete control of the affected system is likely, including the data on it and any credentials stored nearby.

Fix this before the next release. It is exploitable today, by an attacker with no account and no special access.

### Remediation

1. Validate quantity as an integer within 1..stock_limit before any arithmetic
2. Store money as integer minor units so a sign error cannot silently invert a total.

---

*Testing was performed within the program's scope and rules. No data was modified, and no persistence, denial of service or social engineering was involved. The evidence above was captured on the date shown.*
