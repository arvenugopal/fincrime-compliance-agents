# Personal Data Protection Act (PDPA — SG & MY) Handling Controls (Synthetic Summary)

- **Tenant Scope:** `sg-bank`, `my-bank`
- **Jurisdiction:** Singapore PDPA 2012 & Malaysia PDPA 2010
- **Control Area:** Data Minimization, Redaction, Purpose Limitation, Cross-Border Transfer

## Principle 1 — Data Minimization & Redaction
Mask or redact national ID numbers (NRIC/MyKad), passport numbers, emails, phone numbers, and account numbers before sending prompts to LLM inference endpoints or storing diagnostic traces.

## Principle 2 — Purpose Limitation & Tenant Isolation
Restrict retrieval of customer PII to the authorized jurisdiction/bank tenant (`sg-bank` vs `my-bank`) and approved compliance workflows only. Cross-tenant access must fail closed.
