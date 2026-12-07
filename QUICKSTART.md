# IAAF Quick Start (v0.1.0-alpha)

Five-minute demonstration of Evidence Capsule creation and offline verification.

## Prerequisites

- Python 3.11+
- The `cryptography` package (already a dependency)
- Git

No Docker, cloud credentials, or paid AI APIs required.

## Step 1: Install IAAF

```powershell
# From the IAAF repository directory
py -m pip install -e .
```

Verify the installation:

```powershell
py -m iaaf.cli --help
```

## Step 2: Run the demonstration experiment

The demo experiment is at `demo\example-experiment\`. It contains:

- `target.py` — the code under test (deterministic metric function)
- `eval.py` — the evaluator that measures the target
- `experiment.json` — experiment metadata, claims, assurance verdicts
- `evidence/` — execution identity, source provenance, evaluator attestation (self-reported, not independently verified)
- `artifacts/result.json` — the experiment output

## Step 3: Create an Evidence Capsule

```powershell
py -m iaaf.cli capsule create demo\example-experiment -o demo\example.iaaf
```

You should see:

```
Created capsule: demo\example.iaaf
  Capsule ID:  <uuid>
  Experiment:  demo-exp-001
  Signer key:  demo-key-001
  Artifacts:   1
  Evidence:    4
```

The capsule is a `.iaaf` zip archive containing `capsule.json`, `evidence/`,
`artifacts/`, and `signatures/`.

## Step 4: Verify offline

```powershell
py -m iaaf.cli capsule verify demo\example.iaaf -p demo\trust-policy.json
```

You should see an assurance report with per-dimension statuses. The overall
status will be UNKNOWN because execution identity, evaluator independence,
and measurement validity are not independently verified in v0.1 — only
artifact integrity and signature validity can be VERIFIED.

## Step 5: Inspect the capsule

```powershell
py -m iaaf.cli capsule inspect demo\example.iaaf
```

This shows the capsule ID, claims, evidence objects, artifacts, and assurance
verdicts without performing verification.

## Step 6: Demonstrate tamper detection

Copy the capsule, modify an artifact inside, and verify again:

```powershell
# Extract, modify, repackage (manual steps for demonstration)
# Or use a script to modify an artifact byte and re-zip

# Verification should now fail:
py -m iaaf.cli capsule verify demo\example-tampered.iaaf -p demo\trust-policy.json
# Overall Status: CONTRADICTED (or BLOCKED)
```

## Trust Policy

The trust policy (`demo\trust-policy.json`) maps signer key IDs to public keys
and roles. Verification never trusts keys embedded in the capsule itself — it
only trusts keys you explicitly configure in the policy file.

## Output Format

Use `--format json` for machine-readable verification results:

```powershell
py -m iaaf.cli capsule verify demo\example.iaaf -p demo\trust-policy.json -f json
```

## Limitations

- No independent execution witness (v0.1)
- No cross-machine replication (v0.1)
- Demo signing keys only
- No global security score

See `SECURITY.md` for the full security policy.
