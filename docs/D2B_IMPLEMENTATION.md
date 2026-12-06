# IAAF D2-B Trust-Boundary Implementation (Phase 3.11.1)

Status: **broker + provisioning authored; OS identities NOT yet applied; D2-B NOT claimed.**

## Components
- `iaaf/trust/broker.py` — structured `EvalRequest` -> evaluator -> signed `EvalResult`
  (Ed25519, private seed held by evaluator identity). Rejects non-structured input.
- `scripts/provision_iaaf.ps1` (+ `.md`) — reversible creation of `iaaf-eval` /
  `iaaf-exp`, ACLs on IAAF paths, original-ACL recording.
- `scripts/rollback_iaaf.ps1` — removes identities, restores ACLs.

## Identity model (target)
| Identity | Runs | Privileges |
| --- | --- | --- |
| Control Plane | orchestrator/policy/provider | non-admin |
| `iaaf-eval` | evaluator + broker + supervisor | restricted service identity |
| `iaaf-exp` | candidate code in AppContainer/LPAC | no admin, no evaluator/heldout read |

## Enforced guarantees (target, pending provisioning)
- OS confidentiality: held-out readable only by `iaaf-eval`.
- Execution isolation: candidate cannot modify/read evaluator.
- Trusted result delivery: broker-signed results; experiment cannot forge.
- Independent certification: signature verified with public key only.

## OS-enforced test result (Phase 3.11.2, NTFS C:)
- `iaaf-exp` read heldout → **Access is denied** (PermissionDenied). ✅
- `iaaf-eval` read heldout → **IAAF_HELDOUT_SECRET** (allowed). ✅
- ACLs applied: only `Administrators` + `iaaf-eval`; `iaaf-exp` denied.
- Identities + dirs **rolled back** (reversible); unrelated config untouched.

## Hard constraint discovered
- `D:` is **exFAT** → NTFS ACLs are a no-op there. Evaluator/held-out storage
  **must** reside on an NTFS volume (e.g., `C:\IAAF_iaaf`). Code repo may stay on D:.

## Not yet done (D2-B NOT fully claimed)
- Execution isolation (candidate modify evaluator), supervisor-kill, injection,
  network, forge tests still pending. D2-B is only **partially** enforced
  (confidentiality proven); no full claim until all mandatory tests pass.

## Preserved
D2-A disclosures; atomic Git CAS; external-anchor fail-closed; mock-vs-real labels.