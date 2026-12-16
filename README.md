# IAAF: Proof-Carrying Autonomous Experimentation

**Don't just trust an AI's result. Verify its evidence.**

IAAF is an experimental framework and command-line toolkit for running bounded autonomous experiments, checking their outputs, and packaging the resulting evidence for independent review.

It connects an experiment to a configured agent/provider, a target workspace, and an evaluator. The orchestration layer manages experiment rounds, policy and budget checks, worktrees, event records, and artifact-integrity checks. Separately, the Evidence Capsule workflow packages claims and evidence into a signed archive that another person can inspect and verify offline.

> **Current release:** [v0.1.10-alpha](https://github.com/Vaelmir/IAAF/releases/tag/v0.1.10-alpha)  
> **Maturity:** Alpha / research prototype. Do not treat IAAF as a production security boundary or trusted certification service.

## What IAAF provides

### Controlled experiment orchestration

- A CLI-driven experiment loop that works with configured provider adapters. IAAF does not include its own foundation model; you supply or configure the provider.
- Preflight checks, experiment budgets, scoped worktrees, evaluator runs, and provisional keep/discard decisions.
- Event history and recovery tools for inspecting experiment state.
- Artifact manifests and integrity checks, with optional audit-anchor integrations.
- A Windows Sandbox integration for supported Windows environments. Sandbox availability and live isolation testing depend on the host and its configuration.

### Portable Evidence Capsules

An Evidence Capsule is a `.iaaf` archive containing a capsule description, claims, evidence objects, artifact metadata, and a signature. The capsule workflow supports:

- Ed25519 signatures checked against a trust policy supplied separately by the verifier.
- SHA-256 artifact hashes and manifest validation.
- Structural checks for capsule, claim, verdict, evidence-object, and evidence-reference data.
- Cross-reference and experiment-identity checks.
- Strict timestamp-profile validation, including calendar dates, timezone-offset fields, and required evidence timestamps.
- Offline inspection and verification without contacting the original agent or provider.

A capsule is a verifiable package of evidence and assertions. It is not, by itself, proof that the experiment ran correctly, that the host was uncompromised, or that the claimed execution environment was actually isolated.

## Quick start

### Requirements

- Python 3.11 or newer.
- Git.
- The `cryptography` dependency, installed automatically with IAAF.
- A configured provider only when you want to run real agent-driven experiments. The Evidence Capsule demo does not require a paid AI API.

### Install from source

From a terminal:

```powershell
git clone https://github.com/Vaelmir/IAAF.git
cd IAAF

py -3.11 -m venv .venv
.venv\Scripts\Activate.ps1

python -m pip install --upgrade pip
python -m pip install -e .
python -m iaaf.cli --help
```

On Linux or macOS, activate the environment with:

```bash
source .venv/bin/activate
```

### Create and verify a capsule

There is no bundled demo experiment in the repository. Use your own experiment directory (must contain `experiment.json`):

```powershell
# Seal a signed capsule from an experiment directory
python -m iaaf.cli capsule seal path/to/experiment -o experiment.iaaf

# Verify it offline using a separately supplied trust policy
python -m iaaf.cli capsule verify experiment.iaaf --trust-policy path/to/trust-policy.json

# Inspect the capsule structure and contents
python -m iaaf.cli capsule inspect experiment.iaaf

# Request machine-readable verification output
python -m iaaf.cli capsule verify experiment.iaaf -p path/to/trust-policy.json --format json
```

## Using the experiment CLI

The experiment runner is separate from the capsule commands. Start with its built-in help:

```powershell
python -m iaaf.cli run --help
python -m iaaf.cli providers --help
```

A typical workflow is:

1. Prepare a workspace containing the target and evaluator files.
2. Configure the provider adapter and experiment parameters.
3. Run a preflight/dry run before allowing changes.
4. Run the experiment and review the evaluator results and event history.
5. Verify the resulting artifacts and, where appropriate, package the evidence into a capsule.

Useful commands:

```powershell
# Discover configured provider adapters
python -m iaaf.cli providers --config providers.json

# Preflight an experiment workspace without making target changes
python -m iaaf.cli run --repo path/to/workspace --target target.py --eval eval.py --dry-run

# Review recorded experiment events
python -m iaaf.cli status --repo path/to/workspace
python -m iaaf.cli inspect --repo path/to/workspace

# Check the evaluator bundle against the recorded baseline
python -m iaaf.cli verify --repo path/to/workspace --eval eval.py --target target.py
```

The `iaaf verify` command checks the experiment workspace's evaluator-bundle integrity. It is distinct from `iaaf capsule verify`, which verifies a packaged Evidence Capsule against a trust policy.

For the complete command surface and available options, use `python -m iaaf.cli --help` and the relevant subcommand's `--help`.

### Promotion gate

The `iaaf promotion` commands implement the human-in-the-loop approval gate. No change reaches trunk without a verified capsule plus owner-token approval:

```powershell
# Create a pending promotion record for a verified capsule
python -m iaaf.cli promotion create <capsule_id> <experiment_id> --created-by operator

# Approve a pending promotion (requires owner token)
python -m iaaf.cli promotion approve <promotion_id> --owner-token <token> --reason "approved"

# Reject a pending promotion (requires owner token)
python -m iaaf.cli promotion reject <promotion_id> --owner-token <token> --reason "rejected"

# List promotion records
python -m iaaf.cli promotion list [--pending]

# Show budget snapshot from the live ledger
python -m iaaf.cli promotion budget
```

### Cross-backend replication

The `iaaf replication` commands replay candidate code across configured backends to check for agreement:

```powershell
# Run cross-backend replication of a candidate
python -m iaaf.cli replication run <experiment_id> --candidate "print('metric: 2.0')" --backends host_subprocess

# Verify a replication record structure
python -m iaaf.cli replication verify replication_record.json
```

## Understanding assurance results

IAAF reports assurance per claim and dimension rather than collapsing everything into a single security score.

| Status | Meaning |
|---|---|
| `VERIFIED` | The defined check passed for the evidence available to the verifier. |
| `INFERRED` | The conclusion is supported indirectly, but not directly established. |
| `UNKNOWN` | The available evidence does not establish the claim. |
| `BLOCKED` | Verification could not safely establish the result, often because required data is missing or malformed. |
| `CONTRADICTED` | The evidence failed a check or conflicts with the claim. |

A successful signature check means the signature is valid for the capsule contents under the selected trust policy. A successful artifact check means the checked bytes match the declared hashes. Neither means that the experiment's scientific conclusion is true.

In this alpha, claims about execution identity, execution isolation, evaluator independence, measurement validity, statistical confidence, reproducibility, and witness trustworthiness must remain `UNKNOWN` unless suitable independent evidence is actually supplied and verified. Self-reported evidence is not an independent witness.

## Security boundaries and limitations

Read the [IAAF threat model](IAAF_THREAT_MODEL.md) and [assurance model](IAAF_ASSURANCE_MODEL.md) before relying on results.

- **No trusted execution witness:** the current capsule workflow does not independently observe the full execution environment.
- **No automatic truth guarantee:** a signature authenticates capsule contents under a trust policy; it does not certify the correctness of the underlying experiment.
- **No confidentiality guarantee:** do not place secrets or sensitive held-out data in an experiment or capsule unless you have separately designed and validated the required protections.
- **No universal isolation guarantee:** Windows Sandbox support is optional and host-dependent. It does not make every host or execution path safe.
- **No production trust roots by default:** demonstration keys are public test material. Supply and protect your own keys and trust policy.
- **No cross-machine replication guarantee:** a portable archive is not the same as an independently reproduced experiment.
- **No global security score:** assurance remains claim-specific.

### Windows Sandbox note

The Windows Sandbox launcher monitors expected output files and their stability, attempts to close the Sandbox session, and reports a lifecycle failure when expected outputs time out or a detected shutdown attempt fails. This is fail-closed behavior in the launcher path, not a proof that every host-level failure mode is detected.

Live Sandbox-backed integration tests are separate from the hosted test suite and require a configured self-hosted Windows runner with the `windows` and `sandbox` labels. A passing host-side test run does not establish that live Sandbox isolation has been validated on your machine.

## Testing and CI

GitHub Actions runs the host-side Python 3.11 test suite on Ubuntu and Windows. Live Windows Sandbox integration tests use the separate self-hosted runner described above.

To run the tests locally:

```powershell
python -m unittest discover -s tests -v
```

Some live Sandbox tests require an appropriately configured Windows host and should not be interpreted as ordinary cross-platform unit tests.

## Project map

| Path | Purpose |
|---|---|
| `iaaf/cli.py` | Command-line interface |
| `iaaf/orchestrator.py` | Experiment orchestration |
| `iaaf/capsule.py` | Evidence Capsule creation, parsing, signing, and verification |
| `iaaf/policy/` | Charter, authorization, budgets, and interrupt policy |
| `iaaf/context/` | Hypotheses, events, context boundaries, and recovery |
| `iaaf/execution/` | Worktrees, scope, merge, and provider execution capabilities |
| `iaaf/providers/` | Provider adapters and discovery |
| `iaaf/verification/` | Artifact integrity, manifests, statistics, and guardrails |
| `iaaf/anchor/` | Audit-anchor interfaces and receipts |
| `iaaf/vm/` | Exchange handling and Windows Sandbox integration |
| `demo/` | (not present in repo — use your own experiment directory for capsule demos) |
| `tests/` | Unit and integration tests |

## Technical documentation

- [Protocol specification](IAAF_PROTOCOL_SPEC.md)
- [Evidence Capsule schema](IAAF_EVIDENCE_CAPSULE_SCHEMA.json)
- [Claim schema](IAAF_CLAIM_SCHEMA.json)
- [Assurance model](IAAF_ASSURANCE_MODEL.md)
- [Threat model](IAAF_THREAT_MODEL.md)
- [Implementation mapping](IAAF_IMPLEMENTATION_MAPPING.md)
- [Architecture review](ARCHITECTURE_REVIEW.md)
- [Changelog](CHANGELOG.md)
- [Contributing](CONTRIBUTING.md)
- [Security policy](SECURITY.md)

## License

MIT. See [LICENSE](LICENSE).
