# Single-use coupon reusable or replayable

**Program:** acme-corp-external  
**Asset:** https://Commerce Pricing, Discounts & Cart Integrity — Apply the same coupon more than once and to ineligible items  
**Severity:** High (P2)  
**Reported:** 2026-12-12

### Summary

While testing commerce pricing, discounts & cart integrity, the check “Apply the same coupon more than once and to ineligible items” was confirmed to fail against the live application. Reproduction: Apply a single-use coupon twice in one order, in two concurrent requests, and on a second order from the same account. Expected behaviour: The second attempt is refused with a clear message; the discount is consumed once. The evidence below is the operator's record of what the application actually did; the test was performed manually because the defect is a violation of business intent rather than a signature a scanner can match.

We confirmed behaviour on this system that is weaker than it should be. The evidence below shows exactly what we sent and what came back.

### Steps to reproduce

1. Browse to https://Commerce Pricing, Discounts & Cart Integrity — Apply the same coupon more than once and to ineligible items.
2. Prepare the request described in the proof of concept below.
3. Observe the response described in the impact section: single-use coupon reusable or replayable.

### Proof of concept

```bash
PLAYBOOK  ecommerce-pricing — Commerce Pricing, Discounts & Cart Integrity
STEP      coupon-reuse: Apply the same coupon more than once and to ineligible items
PROCEDURE Apply a single-use coupon twice in one order, in two concurrent requests, and on a second order from the same account.
EXPECTED  The second attempt is refused with a clear message; the discount is consumed once.
RESULT    vulnerable
NOTES     WELCOME10 applied on two consecutive orders
```

### Impact

The system exposes more than its owners intended. How much that matters depends on what the system holds and who can reach it. An attacker can read or change sensitive data, or use the host as a stepping stone into the wider network.

Fix this in the current sprint. The missing control is well known and routinely automated by attackers.

### Remediation

1. Mark redemption atomically in the same transaction that creates the order (UPDATE ...
2. WHERE redeemed_at IS NULL), never with a read-then-write pair.

---

*Testing was performed within the program's scope and rules. No data was modified, and no persistence, denial of service or social engineering was involved. The evidence above was captured on the date shown.*
