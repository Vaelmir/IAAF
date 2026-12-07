# IAAF Security Policy

## Supported Versions

| Version | Supported |
|---------|-----------|
| v0.1.0-alpha | Yes |

## Vulnerability Reporting

IAAF is an early prototype (v0.1.0-alpha). It is **not** production-grade
software and makes no claims of universal security or execution isolation.

If you discover a security issue, please report it by opening an issue in this
repository. Do not submit public pull requests with security fixes until the
issue has been triaged.

## Trust Boundaries

IAAF implements the following trust boundaries:

1. **The agent is never its own authority.** The agent proposes and executes
   but cannot sign capsules or grants.
2. **Evidence is independently verifiable.** A third party can verify a
   capsule offline using a separately supplied trust policy.
3. **Assurance is claim-specific.** Each assurance dimension receives its own
   status (VERIFIED / INFERRED / UNKNOWN / BLOCKED / CONTRADICTED). There is
   no global security score.

## What v0.1.0-alpha Does NOT Provide

- Execution isolation
- Confidentiality of held-out data
- Trusted certification
- Enforceable owner interrupt
- Universal security guarantees

## Demo Keys

The demonstration keys in `demo\trust-policy.json` are for demonstration only.
They are **not** production trust roots. Never use them outside the demo
environment.

## Cryptography

IAAF uses Ed25519 signatures (via the `cryptography` library) and SHA-256
content hashing. Keys are never embedded in capsules — trust policies are
supplied separately at verification time.
