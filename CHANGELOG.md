# IAAF Changelog

## v0.1.0-alpha (released)

### Added
- Evidence Capsule creation (`iaaf capsule create`)
- Offline capsule verification (`iaaf capsule verify`)
- Capsule inspection (`iaaf capsule inspect`)
- Deterministic zip archive format for capsules (`.iaaf`)
- Ed25519 signature envelopes for capsule signing
- Trust policy format with key_id → public_key + roles + trusted
- Claim-specific assurance verdicts (VERIFIED / INFERRED / UNKNOWN / BLOCKED / CONTRADICTED)
- 11 assurance dimensions (authorization, source provenance, execution identity,
  execution isolation, confidentiality, artifact integrity, evaluator independence,
  measurement validity, statistical confidence, reproducibility, witness trustworthiness)
- Deterministic demonstration experiment (`demo\example-experiment\`)
- Demo trust policy (`demo\trust-policy.json`)
- CLI commands: `capsule create`, `capsule verify`, `capsule inspect`
- Python module: `iaaf/capsule.py`
- Tests: `tests/test_capsule.py` (23 tests)
- Documentation: README.md, QUICKSTART.md, SECURITY.md, CONTRIBUTING.md, CHANGELOG.md

### Changed
- `iaaf/cli.py` — added capsule subcommands; updated project description
- `README.md` — rewritten for Proof-Carrying Autonomous Experimentation

### Preserved (unchanged)
- All Phase 3.11.12–3.11.14 work: Windows Sandbox integration, LogonCommand,
  completion protocol, isolation tests
- All existing tests (148 host-side tests)
- Existing orchestrator, policy, context, execution, verification modules
- Existing anchor/Ed25519 infrastructure

### Limitations
- No independent execution witness
- No cross-machine replication
- Demo signing keys only (not production trust roots)
- No global security score
- No confidentiality guarantees

### Testing note
Sandbox-backed integration tests were **not** successfully rerun during release
hardening (they time out in this environment). All 171 host-side tests pass
(148 original + 23 capsule tests).

## v0.1.1-alpha (released)

### Fixed
- README trust semantics: execution_identity, evaluator_independence,
  measurement_validity, statistical_confidence corrected from VERIFIED to UNKNOWN
- CHANGELOG test count corrected from 13 to 23
- pyproject.toml package description updated to Proof-Carrying Autonomous Experimentation
- Added MIT LICENSE file at repository root
- Added GitHub Actions CI workflow for Python 3.11 on Windows and Linux
- Strengthened negative tests: cross-experiment substitution now asserts
  verification rejects; unknown protocol version now asserts verification fails;
  missing evidence, wrong signer role, malformed trust policy all tested
- Security review: demo signing key explicitly marked demonstration-only;
  archive path traversal, duplicate entries, symlinks, oversized members all rejected

### Testing note
Host-side tests: 172 pass (148 original + 24 capsule tests).
Sandbox-backed tests not rerun during release hardening.

## v0.1.2-alpha (released)

### Fixed
- **Critical: Self-attested verdict promotion removed.** Capsule-supplied
  AssuranceVerdicts are treated as assertions, not verified facts. The verifier
  no longer promotes embedded VERIFIED verdicts for execution_identity,
  evaluator_independence, measurement_validity, etc.
- **Critical: Signer role enforced.** The capsule signing key MUST have the
  `capsule-signer` role. A key trusted only as an evaluator is rejected.
- **Critical: Missing artifact manifest.** `artifact_integrity` is CONTRADICTED
  (not VERIFIED) when no artifact manifest exists.
- **Archive hardening:** Rejects Windows drive-qualified paths, UNC paths,
  backslash traversal, duplicate entries, symlinks, excessive member count
  (>1000), excessive total uncompressed size (>200 MB), excessive compression
  ratio (>100x), and oversized individual members (>50 MB).
- **Schema version validation:** Unknown capsule schema versions are explicitly
  rejected.
- **Timestamp validation:** Malformed sealed_at timestamps cause rejection.
- 25 capsule tests (up from 24), including forged assurance verdicts,
  cross-experiment substitution, malformed timestamps, unknown schema versions.

### Changed
- `iaaf/capsule.py` — verifier trust-boundary hardening
- `tests/test_capsule.py` — adversarial tests strengthened
- `.github/workflows/ci.yml` — host-side tests separated from Sandbox-backed
  tests; Sandbox tests require self-hosted Windows runner with `sandbox` label

### Testing note
Host-side tests: 173 pass (148 original + 25 capsule tests).
Sandbox-backed tests not rerun during release hardening (require provisioned
Windows runner).

## v0.1.3-alpha (released)

### Fixed
- **Critical: Cross-experiment evidence binding.** The verifier now checks
  that artifact manifest experiment_id matches capsule experiment_id, every
  evidence reference resolves to an existing evidence object, referenced
  evidence belongs to the same experiment, unexpected artifact files are
  rejected, and missing required evidence prevents VERIFIED status.
- **Critical: Timestamp validation strengthened.** Replaced regex-only
  validation with strict ISO-8601 datetime parsing via
  `datetime.fromisoformat()`. Rejects impossible calendar values
  (month 99, day 30 in February, hour 99, etc.), missing timezones, and
  malformed fractional seconds. Invalid timestamps produce BLOCKED.
- **Critical: Unsupported protocol versions.** Unknown capsule schema
  versions now produce explicit BLOCKED with a clear error, not UNKNOWN.
- **Signer role tests strengthened.** Evaluator-only signing keys are
  rejected; unknown signers are rejected; untrusted signers are rejected;
  correctly authorized capsule signers pass signature verification.
- **Archive security regression tests.** Added tests for aggregate size,
  compression ratio, duplicate members, path traversal (backslash and
  forward slash), Windows drive-qualified paths, UNC paths, and symlinks.
- Removed duplicate TestCanonicalJSON class.

### CI
- Ubuntu host tests: `py` replaced with `sys.executable` in
  `tests/test_integration.py` and `tests/test_receipt_signing.py`
- Windows host tests: use `shell: bash` to avoid PowerShell line
  continuation issues
- Sandbox tests remain separate, requiring self-hosted Windows runner

### Testing note
Host-side tests: 187 pass (148 original + 39 capsule tests).
Sandbox-backed tests not rerun during release hardening (require provisioned
Windows runner).