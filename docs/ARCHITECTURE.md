# IAAF Architecture (v4.2 baseline)

Three planes, four components, one independent trust boundary.

```
Policy Plane            Charter · Authorization · Budget Ledger · Interrupt Supervisor
Context & Evidence      ICM · Hypotheses · events.jsonl · Recovery · Handoff · Views
Execution & Verification
  Execution             provider capabilities · discovery · worktrees · scope · CAS merge
  Verification          bundle manifest · artifact integrity · deterministic + 3-seed
                        stats · simplicity · provisional report
Independent Trust Boundary (required for D2-B/C, not assumed under D2-A)
```

## Permanent constraints

1. D2-A never claims execution isolation.
2. D2-A never claims confidentiality.
3. D2-A never claims trusted certification.
4. Agent may never modify its evaluation criteria during an experiment.
5. No blind held-out claims under D2-A.
6. Preserve original research-loop requirements.
7. Never silently overwrite user data.
8. No unnecessary architectural components.

## Experiment lifecycle

```
0 Policy authorize (scope, budget, delta_min); round_started
1 Context goal + assumptions + baseline (sigma_base, seeds)
2 Execution hypothesis
3 Execution patch target.* in worktree; commit(exp id)
4 Verification bundle hash re-check; evaluation_started; run (det:1 | noisy:3 paired)
5 Verification accept if G>max(sigma_base,delta_min) (noisy) / exact & >=delta_min (det); simplicity
6 Keep(CAS base-unchanged -> merge)+round_completed | Discard+round_completed | Crash/Stop->round_interrupted
7 Policy budget--; stop on cap / 8 discards / hash-unlock / owner stop (D2-A best-effort)
8 Authorization heldout + delivery
9 Report (provisional)
```

## Acceptance formula

- Noisy: `G = d*(mean_cand - mean_base)`, accept `G > max(sigma_base, delta_min)`; `sigma_base=0` -> `max(epsilon0, delta_min)`.
- Deterministic: exact re-run match AND `G >= delta_min`.
- `epsilon0` (zero-variance fallback) and `delta_min` (minimum meaningful improvement) are distinct.