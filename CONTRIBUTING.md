# Contributing to IAAF

IAAF is an early prototype (v0.1.0-alpha). Contributions are welcome but
should be scoped to the current release priorities:

- Evidence Capsule creation and verification
- Offline verifier with trust policy
- Demonstration experiments
- Tests and documentation

## How to Contribute

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/your-feature`)
3. Make your changes
4. Run the test suite (`py -m unittest discover -s tests -v`)
5. Commit with a descriptive message
6. Push to your fork and open a pull request

## Code Style

- Follow the existing code conventions in the repository
- No comments in code unless explicitly asked (project convention)
- Type hints using `from __future__ import annotations`
- Dataclasses for structured data
- Pathlib for file paths

## Testing

All tests use Python's built-in `unittest` framework. Run the full suite:

```powershell
py -m unittest discover -s tests -v
```

New features should include tests. Capsule-related tests go in
`tests\test_capsule.py`.

## Documentation

User-facing documentation lives in the repository root:
- `README.md` — overview and quick start
- `QUICKSTART.md` — five-minute demonstration
- `SECURITY.md` — security policy
- `ARCHITECTURE.md` — technical architecture

Protocol specifications are in:
- `IAAF_PROTOCOL_SPEC.md` — fundamental objects and schemas
- `IAAF_ASSURANCE_MODEL.md` — assurance model
- `IAAF_THREAT_MODEL.md` — threat model
- `IAAF_PRIOR_ART_GAP_MATRIX.md` — prior-art comparison
- `IAAF_IMPLEMENTATION_MAPPING.md` — implementation mapping
- `IAAF_CLAIM_SCHEMA.json` — claim schema
- `IAAF_WITNESS_SCHEMA.json` — witness schema
- `IAAF_EVIDENCE_CAPSULE_SCHEMA.json` — capsule schema

## License

See `LICENSE` (preserved from existing repository).
