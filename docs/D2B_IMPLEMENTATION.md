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

## OS-enforced test result (Phase 3.11.3, persistent, NTFS C:\IAAF_iaaf)
Identities (persistent): `iaaf-control` (orchestrator/provider, non-admin), `iaaf-eval` (evaluator/heldout/signing), `iaaf-exp` (candidate). Private python copy at C:\IAAF_iaaf\py (Users RX).
- Candidate as `iaaf-exp`: read heldout **DENIED**, modify evaluator **DENIED**, read signing **DENIED**, modify guardrails **DENIED**, broker admin **DENIED**, child env signing **ABSENT**, is_admin **NO**. ✅
- Broker as `iaaf-eval`: `ok=True metric=2.0`, signed result written. ✅
- Exp terminate supervisor (iaaf-eval): taskkill exit 128 → **not terminated**. ✅
- Control verify signed result: **VERIFY True**. ✅
Reversible: `scripts/rollback_iaaf.ps1` removes users + C:\IAAF_iaaf.

## Not yet enforced (limitations)
- Network restriction, process-injection, reparse/path-escape not yet tested/enforced.
- D2-B is enforced for confidentiality, evaluator/guardrail/signing integrity, non-admin candidate, supervisor survival, trusted result delivery. No claim beyond tested controls.

## Phase 3.11.4 — exFAT control-plane exposure (OPEN BLOCKER)
Ran as `iaaf-exp` against D: (exFAT):
- read source **ALLOWED**, read `.git/config` **ALLOWED**, read `.git/HEAD` **ALLOWED**, read refs **ALLOWED**, create in `.git` **ALLOWED**, create in repo root **ALLOWED**; C: heldout **DENIED**.
**Conclusion: D2-B control-plane integrity is NOT established** — exFAT has no ACLs, so `iaaf-exp` can read/modify the dev repo and Git metadata. Required closure: run the control plane from a protected NTFS deployment and launch candidate code in an AppContainer/LPAC that only permits `C:\IAAF_iaaf\work` (volume-independent). Broker now rejects worktrees outside `C:\IAAF_iaaf\work` and reparse points. D2-B remains **partial**.

## Phase 3.11.4 — supervisor protection gap (OPEN)
- Supervisor ran as `iaaf-eval`; `iaaf-exp` `taskkill /F /PID` returned **exit 0** and the supervisor process was **terminated** (alive=False). Supervisor protection is **NOT enforced** — a restricted experiment identity can terminate the trusted supervisor. Required closure: run supervisor as a protected service identity with a DACL that denies `iaaf-exp` PROCESS_TERMINATE, or use a service PID not reachable by the experiment token.

## Preserved
D2-A disclosures; atomic Git CAS; external-anchor fail-closed; mock-vs-real labels.