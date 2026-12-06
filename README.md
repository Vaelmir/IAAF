# IAAF — Independent AI Agent Framework

Autonomous experimentation system whose claims of improvement are independently defensible.

> An agent can propose an improvement. An evaluator can measure it. Only a suitably trusted verification system can certify it.

## Trust model (D2-A, local experimental mode)

D2-A provides **artifact integrity verification** and **provisional verification only**. It does **NOT** provide:

- execution isolation,
- confidentiality of held-out data,
- trusted certification,
- enforceable owner interrupt.

Certification and enforceable interruption require D2-B/C (separate OS privileges or external evaluator service).

## Layout

- `iaaf/policy` — Charter, Budget Ledger, Authorization, Interrupt Supervisor
- `iaaf/context` — ICM boundary, hypotheses, multi-event JSONL, recovery, handoff, views
- `iaaf/execution` — provider capabilities, discovery, worktrees, scope, CAS merge
- `iaaf/verification` — bundle manifest, artifact integrity, deterministic + 3-seed stats, simplicity, provisional reports
- `iaaf/runtime` — process-tree timeout/kill, durable recovery
- `tests` — unit + integration (unittest, stdlib only)

## Quick start

```
py -m unittest discover -s tests -v
```

## Requirements

Python 3.11+, Git. No third-party dependencies.