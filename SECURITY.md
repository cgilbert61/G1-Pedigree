# Security Policy

## Reporting a Vulnerability

Please report security vulnerabilities privately to **security@g1163rt.ai** with reproduction details. Do not open public GitHub issues for undisclosed vulnerabilities.

## Architectural Security Invariants
- All mutating, revocation, signing, evidence-export, and SIEM configuration endpoints enforce RBAC (`401`/`403`).
- SIEM sink credentials are strictly write-only in API responses.
- Verification fails closed on invalid signatures, expired/revoked links, cycles, depth overflow, or unreachable upstream verifiers.
- Demo bootstrap tokens are disabled unless both `PROFILE=demo` and `ENABLE_DEMO_BOOTSTRAP=true` are explicitly set.
