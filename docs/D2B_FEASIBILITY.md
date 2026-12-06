# D2-B Evaluator Trust-Boundary Feasibility (Phase 3.11)

Read-only host reconnaissance. **No accounts, services, or permissions were created or changed.**

## Host facts (observed)
- Running as `Administrator`; token is elevated (IsInRole Administrator = True).
- Privileges: `SeDebugPrivilege`, `SeImpersonatePrivilege` enabled.
- Local groups: `Administrators` contains only `Administrator`.
- Existing local accounts: `Administrator`, `CodexSandboxOffline`, `CodexSandboxOnline`, `DefaultAccount` (disabled), `Guest` (disabled), `WDAGUtilityAccount` (disabled).
- Tooling present: `icacls.exe`, `runas.exe`, `sc.exe` (System32), `whoami`.

## Feasibility conclusion
A D2-B/C boundary is **technically feasible** on this host because the session is elevated and ACL/identity tooling exists. It is **not yet implemented** — account/service creation is consequential and requires explicit owner authorization.

## Proposed target design (not implemented)
1. **Separate accounts:** `iaaf-evaluator` (runs evaluator + broker) and `iaaf-experiment` (runs agent + candidate). Candidate code runs as `iaaf-experiment` only.
2. **Protected storage:** held-out cases and evaluator readable **only** by `iaaf-evaluator` via NTFS ACLs (`icacls`); `iaaf-experiment` denied read. Evaluator dir integrity-pinned (hash) + ACL.
3. **Trusted evaluator broker:** a small service running as `iaaf-evaluator` accepts candidate output, runs the evaluator, returns a **signed** result (Ed25519) over a channel the experiment user cannot forge.
4. **Restricted candidate execution:** candidate/agent processes run as `iaaf-experiment` (low privilege), never as Administrator; cannot read heldout/evaluator.
5. **Protected supervisor/interrupt:** supervisor runs as `iaaf-evaluator` (or SYSTEM service); experiment user cannot kill it.
6. **Signed result delivery + independent audit access** as in 3.10.x.

## Key caveats
- A separate account **alone** does not solve isolation: the orchestrator currently runs elevated and could read heldout. The orchestrator/agent must itself drop to `iaaf-experiment` for candidate execution.
- `runas`/service account creation, ACL changes, and privilege separation are **consequential** and need owner approval + operational-impact review.
- Even then, this is OS-enforced confidentiality/isolation for the **evaluator/heldout**, distinct from artifact integrity and from independent certification.

## Distinctions preserved
OS-enforced confidentiality · evaluator execution isolation · artifact integrity · trusted result delivery · independent certification. D2-A disclosures unchanged; no D2-B/C claim until enforced and tested.

## Next (requires owner approval)
Provision `iaaf-evaluator`/`iaaf-experiment`, apply ACLs, implement broker + supervisor, and add tests that a candidate process cannot read heldout or modify the evaluator.