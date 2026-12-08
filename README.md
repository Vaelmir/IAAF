# IAAF — Proof-Carrying Autonomous Experimentation

**Don't just trust an AI's result. Verify its evidence.**

IAAF is an independent verification infrastructure for autonomous experiments.
It does not generate hypotheses or execute agents. It accepts work from any
autonomous agent (Codex, Claude, Kimi, local models, custom agents, research
systems) and independently establishes what that work proves.

Every experiment produces an **Evidence Capsule** — a portable, content-addressed,
signed, offline-verifiable package that binds together:

- What was authorized (charter + grant)
- What was hypothesized (with falsifier)
- What was produced (artifact manifest + SHA-256 hashes)
- What conclusions the evidence supports (claim-specific assurance verdicts)

The capsule does **not** yet contain independent witness observations or
independent evaluator attestations. Execution identity, evaluator independence,
and measurement validity claims are therefore UNKNOWN — they are self-reported
by the experiment, not independently observed.

A third party can verify a capsule offline, without trusting the original AI,
orchestrator, or user interface.

## v0.1.9-alpha

This release includes the Evidence Capsule workflow, experiment orchestrator,
provider adapters, Windows Sandbox integration, and offline capsule
verification.

**Limitations (read before use):**

- No independent execution witness — execution-isolation claims are UNKNOWN
- No confidentiality guarantees
- No universal execution isolation
- Demo signing keys are not production trust roots
- No global security score — assurance is claim-specific
- Windows Sandbox lifecycle is best-effort on self-hosted runners

## Quick Start

### Install

```powershell
# From the IAAF repository directory
py -m pip install -e .
```

Requires Python 3.11 or later. The only third-party dependency is
`cryptography>=41.0.0`.

### Five-minute demonstration

```powershell
# 1. Create a capsule from the demo experiment
py -m iaaf.cli capsule create demo\example-experiment -o demo\example.iaaf

# 2. Verify it offline (trust policy supplied separately)
py -m iaaf.cli capsule verify demo\example.iaaf -p demo\trust-policy.json

# 3. Inspect capsule contents
py -m iaaf.cli capsule inspect demo\example.iaaf
```

### Run the experiment orchestrator

```powershell
# Dry run: plan only, no target changes
py -m iaaf.cli run --dry-run

# Run with mock provider (default)
py -m iaaf.cli run

# Run with a specific provider
py -m iaaf.cli run --provider mock --rounds 5 --provider-config providers.json

# Summarize events from a previous run
py -m iaaf.cli status

# Inspect raw events
py -m iaaf.cli inspect --round <round-id>

# Verify artifact integrity of the evaluator bundle
py -m iaaf.cli verify
```

### CLI Reference

```
iaaf run [--rounds N] [--repo <path>] [--target <file>] [--eval <file>]
         [--direction higher|lower] [--delta-min N] [--epsilon0 N]
         [--timeout N] [--seeds N] [--deterministic] [--provider NAME]
         [--provider-config <file>] [--anchor-mode disabled|mock|external]
         [--anchor-endpoint <url>] [--dry-run]

iaaf status [--repo <path>]
iaaf inspect [--repo <path>] [--round <id>]
iaaf verify [--repo <path>] [--eval <file>] [--target <file>]
iaaf anchor <submit|verify> [--repo <path>] [--anchor-dir <dir>]
iaaf providers [--config <providers.json>]

iaaf capsule create <experiment-dir> [-o output.iaaf] [--seed <hex>]
                  [--key-id <id>]
iaaf capsule verify <capsule.iaaf> -p <trust-policy.json> [-f text|json]
iaaf capsule inspect <capsule.iaaf>
```

### Expected verification output

```
IAAF Evidence Capsule Assurance Report
==================================================
Capsule ID:   <uuid>
Experiment:   demo-exp-001
Schema:       iaaf.capsule.v1

Signature:    VALID
Signer:       demo-key-001 (trusted: True)
Roles:        capsule-signer, evaluator
Artifacts:    VALID
Evidence:     VALID

Overall Status: UNKNOWN

Per-Dimension Assurance:
----------------------------------------
  authorization_validity              UNKNOWN
  source_provenance                   UNKNOWN
  execution_identity                  UNKNOWN
  execution_isolation                 UNKNOWN
  confidentiality                     UNKNOWN
  artifact_integrity                  VERIFIED
  evaluator_independence              UNKNOWN
  measurement_validity                UNKNOWN
  statistical_confidence              UNKNOWN
  reproducibility                     UNKNOWN
  witness_trustworthiness             UNKNOWN
```

**What this output means:**

- **Capsule integrity:** VERIFIED — the capsule's artifact hashes match its manifest and its Ed25519 signature is valid under the supplied trust policy.
- **Signature validity:** VALID — the signer (demo-key-001) is trusted in the trust policy.
- **Execution identity:** UNKNOWN — the capsule contains a claim about what executed, but no independent witness observed the runtime.
- **Evaluator independence:** UNKNOWN — no independent evaluator attested to the measurement.
- **Measurement validity:** UNKNOWN — the metric value is self-reported and not independently observed.

A valid capsule signature proves the signer possessed the key and saw the data — it does **not** prove the underlying execution was correct or isolated.

## Repository Layout

```
iaaf/                 Core implementation
  cli.py              Command-line interface
  capsule.py          Evidence Capsule: archive, signing, verification
  orchestrator.py     Experiment loop (D2-A provisional)
  policy/             Charter, budget, authorization, interrupt
  context/            ICM boundary, hypotheses, events, recovery
  execution/          Worktrees, scope, merge, provider capabilities
  verification/       Manifest, integrity, statistics, simplicity, guardrails
  anchor/             Ed25519 signing, receipts, verification
  trust/              Trusted evaluator broker
  runtime/            Process timeout, recovery
  vm/                 Windows Sandbox integration
demo/                 Demonstration experiment
  example-experiment/ Deterministic demo experiment
  trust-policy.json   Demo trust policy
tests/                Unit + integration tests (unittest, stdlib + cryptography)
docs/                 Architecture and design documents
```

## Tests

Run the host-side test suite:

```powershell
python -m unittest discover -s tests -v
```

Windows Sandbox-backed integration tests (`test_vm_integration.py`) require a
self-hosted Windows runner with Windows Sandbox enabled and are not part of the
default host-side suite. See `CONTRIBUTING.md` for CI setup.

## Trust Model

IAAF never asks you to trust the AI. The Evidence Capsule is signed with
Ed25519, and verification is performed against a trust policy you supply
separately. A valid signature proves the signer possessed the key and saw the
data — it does **not** prove the underlying execution was correct or isolated.

Assurance is claim-specific. Each dimension (artifact integrity, execution
identity, isolation, measurement validity, etc.) receives an independent
status: VERIFIED, INFERRED, UNKNOWN, BLOCKED, or CONTRADICTED. There is no
global security score.

## Windows Sandbox

The `iaaf/vm/` module implements Windows Sandbox integration for isolated
candidate execution. Key properties:

- Networking, clipboard, vGPU, audio, video, and printer redirection are disabled.
- Only the per-experiment exchange directories (`input/`, `runtime/`,
  `output/`) are mapped into the sandbox.
- `D:\` and `D:\Projects` are never mapped.
- Windows Sandbox permits only one running instance at a time. The launcher
  closes the sandbox window after output stability is detected; a failed
  shutdown raises `SandboxLifecycleError` rather than reporting success.

See `iaaf/vm/sandbox.py` for the host-side lifecycle implementation.

## Documentation

- `CHANGELOG.md` — release history and per-version changes
- `CONTRIBUTING.md` — how to contribute and run CI
- `SECURITY.md` — security policy and vulnerability reporting
- `QUICKSTART.md` — condensed getting-started guide
- `IAAF_PROTOCOL_SPEC.md` — protocol specification
- `IAAF_ASSURANCE_MODEL.md` — assurance dimension model
- `IAAF_THREAT_MODEL.md` — threat model and trust boundaries
- `IAAF_IMPLEMENTATION_MAPPING.md` — spec-to-implementation mapping
- `IAAF_PRIOR_ART_GAP_MATRIX.md` — prior art comparison
- `ARCHITECTURE_REVIEW.md` — architecture review findings
- `docs/ARCHITECTURE.md` — system architecture
- `docs/PROVIDER_DISCOVERY.md` — provider adapter discovery
- `docs/D2B_IMPLEMENTATION.md` — D2-B implementation notes
- `docs/D2B_FEASIBILITY.md` — D2-B feasibility analysis
- `docs/CONTRACTS.md` — interface contracts
- `docs/SECURITY.md` — document security model
- `docs/SUPERVISOR_DIAG.md` — supervisor diagnostics

## License

MIT — see `LICENSE`.

## Roadmap

- v0.1: Evidence Capsule creation + offline verification
- v0.2: Independent execution witness
- v0.3: Cross-machine replication engine
- v0.4: Richer claim and evidence relationships
- v1.0: Protocol stabilization and verifier interoperability

These are targets, not promises.