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

In v0.1.0-alpha, the capsule does **not** yet contain independent witness
observations or independent evaluator attestations. Execution identity,
evaluator independence, and measurement validity claims are therefore
UNKNOWN — they are self-reported by the experiment, not independently observed.

A third party can verify a capsule offline, without trusting the original AI,
orchestrator, or user interface.

## v0.1.0-alpha — Prototype

This is an early prototype. It demonstrates the Evidence Capsule workflow but
does not yet include an independent execution witness, cross-machine replication,
or a full research knowledge graph.

**Limitations (read before use):**

- No independent execution witness — execution-isolation claims are UNKNOWN
- No confidentiality guarantees
- No universal execution isolation
- Demo signing keys are not production trust roots
- No global security score — assurance is claim-specific

## Quick Start

### Install

```powershell
# From the IAAF repository directory
py -m pip install -e .
```

### Five-minute demonstration

```powershell
# 1. Create a capsule from the demo experiment
py -m iaaf.cli capsule create demo\example-experiment -o demo\example.iaaf

# 2. Verify it offline (trust policy supplied separately)
py -m iaaf.cli capsule verify demo\example.iaaf -p demo\trust-policy.json

# 3. Inspect capsule contents
py -m iaaf.cli capsule inspect demo\example.iaaf

# 4. Tamper with an artifact and verify again (verification should fail)
#    (copy the capsule, modify an artifact inside, re-verify)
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
  authorization_validity              UNKNOWN  (No independent authorization witness in v0.1; grant self-reported)
  source_provenance                   UNKNOWN  (No independent source witness in v0.1; provenance self-reported)
  execution_identity                  UNKNOWN  (No independent execution witness in v0.1; identity claim not independently observed)
  execution_isolation                 UNKNOWN  (No independent execution witness in v0.1; isolation not independently observed)
  confidentiality                     UNKNOWN  (Confidentiality not claimed in v0.1)
  artifact_integrity                  VERIFIED  (Verifies artifact integrity only, not execution correctness)
  evaluator_independence              UNKNOWN  (No independent evaluator witness in v0.1; evaluator integrity not independently established)
  measurement_validity                UNKNOWN  (No independent evaluator witness in v0.1; measurement not independently observed)
  statistical_confidence              UNKNOWN  (No independent statistics witness in v0.1; confidence not independently established)
  reproducibility                     UNKNOWN  (No cross-backend replication in v0.1)
  witness_trustworthiness             UNKNOWN  (No independent witness in v0.1)
```

**What this output means:**

- **Capsule integrity:** VERIFIED — the capsule's artifact hashes match its manifest and its Ed25519 signature is valid under the supplied trust policy.
- **Signature validity:** VALID — the signer (demo-key-001) is trusted in the trust policy.
- **Execution identity:** UNKNOWN — the capsule contains a claim about what executed, but no independent witness observed the runtime.
- **Evaluator independence:** UNKNOWN — no independent evaluator attested to the measurement.
- **Measurement validity:** UNKNOWN — the metric value is self-reported and not independently observed.

A valid capsule signature proves the signer possessed the key and saw the data — it does **not** prove the underlying execution was correct or isolated.

## CLI Reference

```
iaaf capsule create <experiment-dir> [-o output.iaaf] [--seed <hex>] [--key-id <id>]
iaaf capsule verify <capsule.iaaf> -p <trust-policy.json> [-f text|json]
iaaf capsule inspect <capsule.iaaf>
iaaf run [--rounds N] [--repo <path>] [...]
iaaf status [--repo <path>]
iaaf inspect [--repo <path>] [--round <id>]
iaaf verify [--repo <path>] [--eval <file>] [--target <file>]
iaaf anchor <submit|verify> [--repo <path>] [--anchor-dir <dir>]
iaaf providers [--config <providers.json>]
```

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
  vm/                 Windows Sandbox integration (reused from earlier phases)
demo/                 Demonstration experiment (v0.1.0-alpha)
  example-experiment/ Deterministic demo experiment
  trust-policy.json   Demo trust policy
tests/                Unit + integration tests (unittest, stdlib + cryptography)
```

## Trust Model

IAAF never asks you to trust the AI. The Evidence Capsule is signed with
Ed25519, and verification is performed against a trust policy you supply
separately. A valid signature proves the signer possessed the key and saw the
data — it does **not** prove the underlying execution was correct or isolated.

Assurance is claim-specific. Each dimension (artifact integrity, execution
identity, isolation, measurement validity, etc.) receives an independent
status: VERIFIED, INFERRED, UNKNOWN, BLOCKED, or CONTRADICTED. There is no
global security score.

## Security

See `SECURITY.md` for the security policy and vulnerability reporting.

## License

MIT — see `LICENSE`.

## Roadmap

- v0.1: Evidence Capsule creation + offline verification (this release)
- v0.2: Independent execution witness
- v0.3: Cross-machine replication engine
- v0.4: Richer claim and evidence relationships
- v1.0: Protocol stabilization and verifier interoperability

These are targets, not promises.
