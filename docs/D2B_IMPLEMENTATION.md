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

## Phase 3.11.5 — trusted deployment + supervisor service (PARTIAL)
- Trusted runtime deployed to `C:\IAAF_iaaf\control` (NTFS), ACL: Admins F, iaaf-control F, iaaf-eval RX, iaaf-supervisor RX, **iaaf-exp none**; VERSION records `commit=183bba8…`. D:\IAAF remains dev-only.
- Supervisor service `iaaf-supervisor` created with **restricted service DACL** (sdset): only SYSTEM+Admins full; Users query only. `iaaf-exp` `sc stop` → **OpenService FAILED 5 (Access denied)** ✅.
- Still OPEN: service needs a proper service host (SCM start 1053) to run as SYSTEM; process-object DACL (PROCESS_TERMINATE/VM_WRITE/CREATE_THREAD) protection untested; AppContainer/LPAC candidate launch not yet implemented (D: exFAT still readable by iaaf-exp); network/injection/hard-link tests pending. **D2-B NOT established.**

## Preserved
D2-A disclosures; atomic Git CAS; external-anchor fail-closed; mock-vs-real labels.
## Phase 3.11.6 - provider isolation enforced; native isolation unverified
- iaaf-control (model-provider identity): control code ACL = RX -> read ALLOWED, write DENIED; work write ALLOWED. Provider cannot modify trusted code.
- sc sdset service DACL denies iaaf-exp SERVICE_STOP/CHANGE/DELETE (verified error 5).
- UNVERIFIED native sources: scripts/supervisor_service.cs (proper ServiceBase + restricted SID), scripts/appcontainer_launcher.cs (AppContainer scoped to work). Not compiled/tested.
- OPEN: service host not running (1053), AppContainer not enforced, D: exFAT still readable by iaaf-exp, network/injection/hardlink tests pending. D2-B NOT established.

## Phase 3.11.6 (compile attempt) - supervisor NOT operational
- Compiled scripts/supervisor_service.cs -> C:\IAAF_iaaf\iaaf-supervisor.exe (ServiceBase host, OnStart returns via background thread).
- Service iaaf-supervisor created with restricted service DACL; obj= NT SERVICE\\iaaf-supervisor. Start fails with error 87 (ERROR_INVALID_PARAMETER) even as LocalSystem. Supervisor NOT operational; process-object DACL untested.
- AppContainer launcher source not compiled/tested. D: exFAT still readable by iaaf-exp. D2-B NOT established.

## Phase 3.11.8 - native supervisor OPERATIONAL; AppContainer blocked
- Root cause of error 87: malformed sc create config (token passing), NOT account/CLR. Recreated via New-Service.
- Native C++ probe (scripts/supervisor_probe.cpp) compiled with g++ -> RUNNING/STOPPED cleanly (START_PENDING->RUNNING->STOP_PENDING->STOPPED logged).
- Real iaaf-supervisor (C:\IAAF_iaaf\iaaf-supervisor.exe) recreated via New-Service -> RUNNING under NT SERVICE\\iaaf-supervisor, sdset restricted SID. iaaf-exp taskkill -> Access denied; process ALIVE.
- AppContainer launcher (scripts/appcontainer_probe.cpp) compiled, but CreateAppContainerProfile not resolvable (kernel32/kernelbase) in this environment -> AppContainer candidate isolation BLOCKED. D: exFAT exposure remains.
- D2-B NOT established.

## Phase 3.11.9 - AppContainer API corrected; isolation NOT achieved
- CreateAppContainerProfile resolves from **userenv.dll** (not kernel32/kernelbase). Launcher runs, child exit 0.
- BUT candidate read D:\\IAAF source, .git\\config, control\\VERSION, heldout secret, signing seed -> AppContainer inherits the launching Administrator token; no filesystem restriction.
- Required: launch under a restricted/LPAC token as non-admin (iaaf-exp) and grant only work; AppContainer alone is insufficient with an admin parent.
- D2-B NOT established; D: exposure remains.

## Phase 3.11.10 - VM candidate isolation (Windows Sandbox) - BLOCKED on feature
- Host: Win11 Pro 24H2 build 26100; Hyper-V present, hypervisor=True; RAM 15.9GB; C free 21.4GB.
- Windows Sandbox: Containers-DisposableClientVM **Disabled**; WindowsSandbox.exe absent -> requires feature enable + reboot (not forced).
- Implemented host-side (tested): iaaf/vm/exchange.py (untrusted artifact validation: name/type/reparse/size/unexpected/hash), iaaf/vm/sandbox.py (.wsb disables networking/clipboard/vGPU/device redirection; maps ONLY disposable exchange; never D: or D:\\Projects), launcher fails closed if sandbox absent.
- Candidate no longer runs as host iaaf-exp; exchange is the only writable surface.
- D2-B NOT established (guest unavailable). Real Kimi-through-VM test pending sandbox enablement.
