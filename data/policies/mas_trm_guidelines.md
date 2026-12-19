# MAS Technology Risk Management (TRM) Guidelines (Synthetic Summary)

- **Tenant Scope:** `sg-bank`, `my-bank`
- **Jurisdiction:** Singapore (MAS) — referenced regionally for third-party assurance
- **Control Area:** Access Control, Encryption, Logging, Change Management, Third-Party / Vendor Risk

## Section 5 — Third-Party and Cloud Service Provider Risk
Obtain independent assurance reports (e.g., SOC 2 Type II) for material service providers. Review opinion type, audit period, control exceptions, subservice organization carve-outs, and Complementary User Entity Controls (CUECs).

## Section 9 — Access Control (Logical Access)
Enforce least privilege, multi-factor authentication (MFA), periodic access reviews, and timely termination revocation (within 24 hours). Any revocation exceptions must be remediated and tracked.

## Section 11 — System Development, Change Management & Security
Segregate development, testing, and production changes. Enforce peer review, automated testing, and change approval tickets before release.

## Section 12 — Cryptography & Key Management
Encrypt sensitive customer and transaction data at rest and in transit using strong cryptography with rotating keys managed in KMS/HSM.

## Section 14 — Security Monitoring & Audit Logging
Maintain tamper-evident, centralized audit logs with synchronized timestamps and retention covering access, administrative actions, and security events.
