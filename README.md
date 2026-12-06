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

## Providers

`mock` is the deterministic test provider (never reported as real). Real
providers are configured, not hardcoded:

```
py -m iaaf.cli providers --config providers.json
py -m iaaf.cli run --repo . --provider real --provider-config providers.json
```

`providers.json` is a list of `{name, argv, probe, capabilities, mock}`.
A provider is available only if its `probe` exits 0; otherwise use fails closed.

## Requirements

Python 3.11+, Git. No third-party dependencies.