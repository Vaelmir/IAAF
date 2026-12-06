# IAAF Security (D2-A)

D2-A is a **local experimental mode with tamper detection**. It provides:

- **Artifact integrity verification** — digest of the identified evaluator bundle
  matches an externally trusted digest.

It does **NOT** provide:

- execution isolation (evaluator/runtime/output/result may be interfered with),
- confidentiality (a same-user process may read held-out data if it knows the path),
- trusted certification (results are provisional),
- enforceable owner interrupt (cooperative, best-effort),
- blind held-out validation.

Certification and enforceable interruption require **D2-B** (separate OS
account/token) or **D2-C** (external evaluator service), with correctly
configured privilege boundaries.

The agent must never be able to modify its evaluation criteria during an
experiment; the evaluator bundle is pinned by hash at load and re-verified at
keep time. This is integrity of the artifact, not of the running system.

## Audit-anchor signing (3.10.2)

Receipts use **Ed25519 (asymmetric)**:
- The remote anchor holds the **private seed** (`IAAF_ANCHOR_PRIVATE_SEED`) and signs.
- IAAF holds **only the public key** (`IAAF_ANCHOR_PUBLIC_KEY`) and verifies locally.
- The model/experiment subprocess never receives private material; verification
  keys can be shared without granting signing authority.
- Invalid or revoked signatures fail closed (key-id revocation + rotation).

Storage guarantees are **not** assumed: append-only API behavior, access control,
and retention-lock/WORM are properties of the actual configured service and must
be verified. External anchoring protects historical evidence only — it is **not**
D2-B/C execution isolation and does not prove the evaluator executed honestly.