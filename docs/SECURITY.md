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