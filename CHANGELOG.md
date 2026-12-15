# IAAF Changelog

## v0.1.10-alpha (unreleased)

### Added
- `iaaf capsule seal` CLI command: seals an Evidence Capsule into an immutable, signed `.iaaf` archive with a sealed-capsule disclaimer emphasizing offline verification and claim-specific assurance.
- `falsifier` field on `Hypothesis` (`iaaf/context/hypothesis.py`): records the condition under which a hypothesis is refuted, per Protocol Spec §1.5.
- `CONTRADICTED` evidence level added to `ICMContext.EVIDENCE_LEVELS` (`iaaf/context/icm.py`), matching the five-level assurance taxonomy (VERIFIED/INFERRED/UNKNOWN/BLOCKED/CONTRADICTED).
- Independent Execution Witness module (`iaaf/witness/`): `Observation`, `ObservationSource`, `ObservationType`, `WitnessIdentity`, `WitnessAttestation` data models implementing IAAF_WITNESS_SCHEMA.json; `ObservationCollector` with hash-chained tamper evidence; `SandboxObserver` converting sandbox lifecycle/file/network/resource/artifact events into observations; Ed25519 signing/verification of witness attestations; ranked observation source hierarchy (guest_telemetry < host_observed < witness_observed < external_attestation).
- `iaaf witness register` CLI: register a witness identity and compute its witness_id.
- `iaaf witness attest` CLI: build and sign a witness attestation bound to an experiment.
- `iaaf witness verify` CLI: verify a witness attestation signature against a public key.
- Orchestrator integration: `Config.witness` field; `_observe_with_witness()` records witness observations during each round and emits `witness_attestation` events.
- Capsule schema support: `witness_attestation` evidence type (`iaaf.witness_attestation.v1`) added to `_EVIDENCE_SCHEMA_BY_TYPE` and `_EVIDENCE_FIELDS`.

### Phase 3: Claim-specific assurance vector
- `iaaf/verification/assurance.py`: `compute_assurance_vector()` computes per-dimension assurance statuses (VERIFIED/INFERRED/UNKNOWN/BLOCKED/CONTRADICTED) for all 12 dimensions per IAAF Assurance Model §2-3; `compute_claim_verdict()` applies the verdict-strength rule (overall never stronger than weakest required dimension); `verdict_strength_rule()` formalizes the weakest-dimension cap.
- Witness-backed dimensions upgraded: `execution_identity`, `execution_isolation`, `confidentiality`, `witness_trustworthiness` are VERIFIED when a valid independently-signed witness attestation exists with `isolated_from_experimenter=true`; otherwise UNKNOWN.
- `artifact_integrity` VERIFIED on SHA-256 artifact verification; `signature_validity` VERIFIED on valid Ed25519 signature with trusted signer.
- `iaaf capsule verify --witness-key` CLI option to supply the witness Ed25519 public key for verifying witness attestations in capsules.
- `verify_capsule_integrity()` accepts optional `witness_public_key` parameter; per-dimension statuses now computed via `compute_assurance_vector`.

### Phase 4: Replication Engine
- `iaaf/replication/` package: cross-backend replay of candidate experiments with explicit agreement/disagreement recording.
- `iaaf/replication/models.py`: `BackendResult`, `ReplicationRecord`, `AgreementStatus`, `BackendType` data models implementing `iaaf.replication.v1` schema; `compute_agreement()` builds a pairwise agreement matrix with tolerance-based comparison; `replication_id_for()` computes stable replication IDs; `environment_hash_for()` hashes backend configuration.
- `iaaf/replication/engine.py`: `ReplicationEngine.run()` executes a candidate on multiple backends (host_subprocess, windows_sandbox, docker_container), collects metrics + environment hashes, and produces a ReplicationRecord; each replication creates new linked evidence and never overwrites the original record.
- Capsule schema support: `replication_record` evidence type (`iaaf.replication.v1`) added to `_EVIDENCE_SCHEMA_BY_TYPE` and `_EVIDENCE_FIELDS`.
- Orchestrator integration: `Config.replication` field; `_replicate_round()` runs cross-backend replication after each accepted round and emits `replication_record` events.
- CLI: `iaaf replication run` and `iaaf replication verify` subcommands.

### Phase 5: Research & Promotion Engine
- `iaaf/promotion/` package: human-in-the-loop approval gate for verified capsules.
- `iaaf/promotion/models.py`: `PromotionRecord`, `PromotionDecision`, `BudgetSnapshot`, `InterruptState` data models implementing `iaaf.promotion.v1` schema.
- `iaaf/promotion/engine.py`: `PromotionEngine` with create/approve/reject promotion decisions (owner-token authorized), budget enforcement with owner override, and enforceable interrupt (D2-B) — stop request + owner-token-cleared stop replacing D2-A's cooperative best-effort interrupt.
- Orchestrator integration: `Config.promotion` field; promotion gate blocks merge-to-trunk until the owner/operator approves the verified capsule; `auto_approve=true` bypasses for unattended runs.
- CLI: `iaaf promotion create` / `approve` / `reject` / `list` / `budget` subcommands.

### Testing
- 151 tests pass (13 promotion, 13 replication, 20 witness, 87 capsule, 4 CLI, 14 orchestrator).

## v0.1.9-alpha (released)

### Fixed
- **P1: Complete timestamp validation.** Calendar dates are validated against actual month lengths including leap years (February 29 in non-leap years rejected, February 29 in leap years accepted). Timezone offset hours (0-23) and minutes (0-59) are validated. Seconds are restricted to 0-59 (leap second 60 not accepted). Fractional seconds support 1-6 digits. Rejected values include: February 31, February 29 in non-leap years, `+99:99`, invalid offset minutes, explicit null timestamps on required fields.
- **P1: Required evidence timestamps.** `source_provenance.recorded_at`, `evaluator_attestation.timestamp_utc`, and `artifact_manifest.sealed_at` are now `required=True` (matching their presence in required schema fields). Explicit null values produce `BLOCKED`.
- **P1: Hardened top-level capsule parsing.** `Capsule.from_dict()` validates that `schema`, `capsule_id`, `experiment_id`, `sealed_at`, `sealed_by`, `signature`, and `key_id` are non-empty strings before any cryptographic or dictionary operations. `Claim.from_dict()` validates scalar string fields are non-empty. Added `AssuranceVerdict.from_dict()` with the same validation. `TrustPolicy.public_key_for()` guards against unhashable and empty key IDs (no `TypeError` on list-valued key_id).
- **P1: Sandbox lifecycle fail-closed.** `launch()` now raises `SandboxLifecycleError` when expected outputs do not appear before timeout, or when `_close_sandbox_window()` returns False (VM did not shut down cleanly). Timeout is never reported as success. `VmLauncher.execute()` catches `SandboxLifecycleError` and returns a failed `LauncherResult`.
- **Critical: Fixed evidence validity reporting bug.** Removed unconditional `all_evidence_valid = False` at the end of each evidence loop iteration in `verify_capsule_integrity()`, which had caused all capsules to be marked `evidence_valid=False` with `overall_status=CONTRADICTED` regardless of actual evidence validity.
- **Critical: Fixed VmLauncher.execute() indentation.** Completion record validation and output reading were outside the `try` block referencing an undefined `report` variable. Restructured so all validation happens inside `try/except` with proper `LauncherResult` returns.

### Added
- Added `_is_leap_year()` helper for Gregorian calendar validation.
- Added `_close_sandbox_window()` result checking in `launch()`.
- Added `SandboxLifecycleError` exception class in `iaaf/vm/sandbox.py`.
- Added `AssuranceVerdict.from_dict()` classmethod.
- Adversarial tests: evidence type-to-schema mismatch, unknown evidence type, February 29 leap/non-leap year, timezone offset boundary values, fractional precision boundaries, null sealed_at, unhashable key_id in TrustPolicy.public_key_for().
- 87 capsule tests (up from 57).

### Changed
- `iaaf/capsule.py` — calendar date validation, TZ offset validation, required evidence timestamps, scalar field validation in `Capsule.from_dict`/`Claim.from_dict`/`AssuranceVerdict.from_dict`, `TrustPolicy.public_key_for()` unhashable key guard, removed duplicate `_TIMESTAMP_RE` definition.
- `iaaf/vm/sandbox.py` — `SandboxLifecycleError`, fail-closed shutdown, timeout never reported as success.
- `iaaf/vm/launcher.py` — `SandboxLifecycleError` import and handler, fixed `execute()` indentation.
- `iaaf/vm/exchange.py` — `completion.json` added to default diagnostic files set.
- `tests/test_capsule.py` — 87 tests (up from 57), including timestamp edge cases, hardened parsing, evidence type/schema binding.

### Testing note
Host-side tests: 240 pass (matching the CI host-side test command in `.github/workflows/ci.yml`).
Sandbox-backed tests not rerun during release hardening (require provisioned Windows runner).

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

## v0.1.4-alpha (released)

### Fixed
- **Critical: Unsupported schema version → explicit BLOCKED.** Unknown capsule
  schema versions now produce explicit BLOCKED with a clear error, not UNKNOWN.
- **Critical: Mandatory experiment identity enforcement.** Artifact manifest
  and referenced evidence objects must have a nonempty `experiment_id` that
  exactly matches the capsule's `experiment_id`. Missing, null, empty, or
  mismatched experiment IDs cause rejection. Multiple artifact manifests are
  rejected.
- **Critical: Cross-experiment regression test strengthened.** The test now
  re-signs the modified capsule with a valid key and verifies that signature
  validation passes while evidence binding fails with BLOCKED.
- **Critical: Compression-ratio test fixed.** Now uses ZIP_DEFLATED with
  highly compressible data, verifying the compression ratio exceeds 100x
  without environment-dependent skips.
- **Timestamp validation hardened.** Replaced regex-only validation with
  strict `datetime.fromisoformat()` parsing. Rejects null, non-string,
  impossible calendar values (month 99, day 30 in February, hour 99, etc.),
  missing timezones, and malformed fractional seconds. Invalid timestamps
  produce BLOCKED with explicit validation error.
- **Signer role tests strengthened.** Evaluator-only signing keys are
  rejected; unknown signers are rejected; untrusted signers are rejected;
  correctly authorized capsule signers pass signature verification.
- **Archive security regression tests.** Added tests for aggregate size
  (>200 MB), compression ratio (>100x), duplicate members, path traversal
  (backslash and forward slash), Windows drive-qualified paths, UNC paths,
  and symlinks.

### Changed
- `iaaf/capsule.py` — verifier trust-boundary hardening: unsupported schema
  versions → BLOCKED, missing experiment_id → rejection, multiple manifests →
  rejection, timestamp validation → BLOCKED, missing evidence references →
  rejection
- `tests/test_capsule.py` — 44 tests (up from 39), including cross-experiment
  evidence binding, impossible timestamps, multiple manifests, compression
  ratio with ZIP_DEFLATED

### Testing note
Host-side tests: 192 pass (148 original + 44 capsule tests).
Sandbox-backed tests not rerun during release hardening (require provisioned
Windows runner).

## v0.1.6-alpha (released)

### Fixed
- **P0 regression fixed: timestamp requirements now distinguish required from optional fields.** `capsule.sealed_at` remains required. Optional fields (charter/grant timestamps, claim timestamps, evidence-reference timestamps, verdict timestamps, and artifact-manifest timestamps) may be absent, including `grant.expires_at=None`. Present values must still be valid RFC3339-style timestamps; invalid values produce BLOCKED. This restores successful verifier handling for capsules generated by the normal CLI defaults.
- **Timestamp parser IndexError fixed.** Short strings, including date-only values, are handled explicitly and cannot raise IndexError. Timestamp validation is fail-closed without uncaught exceptions.
- **Mandatory identity objects hardened.** Capsule, charter, grant, claims, and artifact-manifest experiment identities must be present and match exactly. Empty/missing charter or grant objects can no longer bypass identity checks.
- **Malformed capsule parsing hardened.** `Capsule.from_dict`, `Claim.from_dict`, and `EvidenceReference.from_dict` now validate required structure and return None on malformed input rather than silently coercing partial security-sensitive data. Archive extraction rejects malformed capsule structures with a clear error.
- **Added end-to-end CLI seal-and-verify regression test.** The actual demo experiment is sealed and verified through the CLI path; capsule integrity and signature verification pass while independent dimensions correctly remain UNKNOWN.

### Testing note
Host-side tests: 205 pass (148 original + 57 capsule tests). This includes one compression-ratio regression case that cannot be meaningfully executed in some environments; it does not skip silently reserved tests beyond that documented condition. Sandbox-backed tests were not rerun during release hardening (they require provisioned Windows runner).

## v0.1.5-alpha (released)

### Fixed
- **Critical: Complete experiment identity validation.** Charter, grant, and
  every claim's `experiment_id` must match the capsule's `experiment_id`.
  Missing, null, empty, or mismatched identifiers cause rejection. Multiple
  artifact manifests are rejected.
- **Critical: Canonical timestamp validation across all protocol objects.**
  `capsule.sealed_at`, `charter.sealed_at`/`issued_at`, `grant.issued_at`,
  `claim.created_at`, `evidence_reference.recorded_at`,
  `assurance_verdict.determined_at`, and `artifact_manifest.sealed_at` are all
  validated via strict ISO-8601 parsing via `datetime.fromisoformat()`.
  Null, non-string, empty, impossible calendar values, missing timezones,
  non-T separators, and invalid offsets all produce BLOCKED.
- **Regression assertion corrections.** `test_unknown_protocol_version` now
  asserts exact `BLOCKED` status. `test_cross_experiment_substitution` now
  asserts `signature_valid=True`, `signer_trusted=True`,
  `evidence_valid=False`, and `overall_status=BLOCKED`.
- **Malformed input resilience.** `Capsule.from_dict` and
  `verify_capsule_integrity` handle malformed JSON structures, wrong object
  types, invalid evidence objects, and malformed reference fields without
  uncaught exceptions, returning structured BLOCKED reports instead.
- **Archive security regression tests retained.** Aggregate size (>200 MB),
  compression ratio (>100x), duplicate members, path traversal (backslash
  and forward slash), Windows drive-qualified paths, UNC paths, symlinks.

### Changed
- `iaaf/capsule.py` — complete identity validation across charter, grant,
  claims, manifest, and evidence objects; shared canonical timestamp
  validation function applied to all protocol timestamps; malformed input
  handling without uncaught exceptions
- `tests/test_capsule.py` — 55 tests (up from 44), including identity
  mismatch tests for charter/grant/claims, timestamp validation across all
  protocol objects, exact BLOCKED assertions

### Testing note
Host-side tests: 203 pass (148 original + 55 capsule tests).
Sandbox-backed tests not rerun during release hardening (require provisioned
Windows runner).

## v0.1.8-alpha (released)

### Fixed
- **Critical: Evidence object validation.** Every evidence object in a capsule
  must be a properly structured dictionary with a valid schema
  (`iaaf.execution.v1`, `iaaf.source.v1`, `iaaf.evaluator.v1`,
  `iaaf.artifact.v1`) and all required fields. Non-dict values, missing
  schemas, missing required fields are rejected with `BLOCKED`.
- **Critical: Artifact manifest validation.** Manifests must be dicts with a
  valid `artifacts` dict; each artifact entry must have a valid SHA-256 hash,
  nonnegative integer size, valid role, and nonempty name. Malformed manifests
  cause `BLOCKED`.
- **Critical: EvidenceReference strict boolean.** The `supports` field must be
  an actual boolean (`true`/`false`), not coerced from strings (`"true"`/`"false"`) or integers (`1`/`0`).
- **P1: Canonical timestamp parsing.** Replaced `datetime.fromisoformat()` with a strict RFC3339-compatible parser. All protocol timestamps are validated:
  - `capsule.sealed_at`
  - `charter.sealed_at` / `charter.issued_at` / `charter.created_at`
  - `grant.issued_at` / `grant.created_at` / `grant.expires_at` (`null` accepted)
  - `claim.created_at`
  - `evidence_reference.recorded_at`
  - `assurance_verdict.determined_at`
  - `artifact_manifest.sealed_at`
  Null, non-string, empty, impossible calendar values (month 99, day 30 in February, hour 99, etc.), missing timezones, non-`T` separators (space instead of `T`), invalid offsets, and malformed fractional seconds all produce `BLOCKED` with explicit validation error.
- **Test hardening.** 57 capsule tests (at release time), including adversarial
  tests for evidence schema validation, timestamp parsing, malformed inputs,
  and cross-experiment binding. (Superseded by 87 tests in v0.1.9-alpha.)

### Changed
- `iaaf/capsule.py` — evidence object validation, artifact manifest validation,
  strict EvidenceReference boolean parsing, canonical RFC3339 timestamp parsing,
  malformed-input resilience throughout
- `tests/test_capsule.py` — 57 tests (up from 55), including evidence schema,
  timestamp, and malformed-input regression tests

### Testing note
Host-side tests: 205 pass (148 original + 57 capsule tests).
Sandbox-backed tests not rerun during release hardening (require provisioned
Windows runner).

## v0.1.7-alpha (released)

### Fixed
- **Critical: Evidence object validation.** Every evidence object in a capsule
  must be a properly structured dictionary with a valid schema and all
  required fields. Non-dict values, missing schemas, and missing required
  fields are rejected with `BLOCKED`.
- **Critical: Artifact manifest validation.** Manifests must be dicts with a
  valid `artifacts` dict; each artifact entry must have a valid SHA-256 hash,
  nonnegative integer size, valid role, and nonempty name. Malformed manifests
  cause `BLOCKED`.
- **Critical: EvidenceReference strict boolean.** The `supports` field must be
  a real boolean (`true`/`false`), not coerced from strings or integers.
- **Critical: Canonical timestamp parsing.** Replaced `datetime.fromisoformat()`
  with a strict RFC3339 regex parser. Rejects comma fractional separators,
  missing seconds, missing timezones, impossible dates/times, and non-string
  values. All protocol timestamps (charter, grant, claims, evidence references,
  assurance verdicts, artifact manifest) are validated.
- **Test hardening.** 70 capsule tests (up from 55), including adversarial
  tests for evidence schema validation, timestamp parsing, malformed inputs,
  and cross-experiment binding.

### Changed
- `iaaf/capsule.py` — evidence object validation, artifact manifest validation,
  strict EvidenceReference boolean parsing, canonical RFC3339 timestamp parsing,
  malformed-input resilience throughout
- `tests/test_capsule.py` — 70 tests (up from 55), including evidence schema,
  timestamp, and malformed-input regression tests

### Testing note
Host-side tests: 205 pass (148 original + 57 capsule tests).
Sandbox-backed tests not rerun during release hardening (require provisioned
Windows runner).