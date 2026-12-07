# IAAF Changelog

## v0.1.0-alpha (unreleased)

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
- Tests: `tests/test_capsule.py` (13 tests)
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
