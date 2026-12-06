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

## Not yet done (requires owner-approved provisioning + tests)
- Create the two accounts, apply ACLs, AppContainer candidate launch.
- Runtime tests: read heldout (deny), modify evaluator (deny), inject, access
  signing material (deny), escape sandbox, unauthorized network, kill supervisor,
  forge result. **D2-B is not claimed until these OS-enforced tests pass.**

## Preserved
D2-A disclosures; atomic Git CAS; external-anchor fail-closed; mock-vs-real labels.