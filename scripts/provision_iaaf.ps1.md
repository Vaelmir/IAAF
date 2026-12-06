# IAAF D2-B Provisioning (REVERSIBLE)

Dedicated IAAF-only identities for the evaluator trust boundary. Narrowly scoped:
creates two local accounts and ACLs on IAAF-specific paths only. Does NOT touch
global policy or unrelated accounts. Record original ACLs before changing.

Run elevated. Rollback with `rollback_iaaf.ps1`.

- IAAF Control Plane: runs the orchestrator (should drop to restricted user for
  candidate execution; not admin).
- `iaaf-eval` (Trusted Evaluator Service): owns evaluator + held-out; signs results.
- `iaaf-exp` (Experiment Sandbox): runs candidate code; NO read access to
  evaluator/held-out; NO admin.

AppContainer/LPAC is the intended candidate isolation; Job Objects are lifecycle
only (not a security boundary).