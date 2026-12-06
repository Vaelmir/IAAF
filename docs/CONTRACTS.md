# IAAF Contracts

## events.jsonl

One JSON object per line, durable (flush + fsync).

```json
{"event_id":"<hex>","round_id":"<id>","ts":"<iso>","type":"round_started","data":{}}
```

Types: `round_started`, `evaluation_started`, `round_completed`, `round_interrupted`.
Terminal: `round_completed`, `round_interrupted`.

Recovery: partial trailing record -> `truncated=true`; round with no terminal ->
synthesize one `round_interrupted` (idempotent).

## Evaluator bundle manifest

Identity = runtime version + entry + transitively imported local modules +
fixtures/helpers + env allowlist + external snapshots + cwd + native libs.
`bundle_sha256` is the artifact digest. Uncaptured dynamic dependency fails closed.

## Authorization

Auto: edit_target, run_evaluator, worktree_commit, worktree_rollback, append_jsonl.
Owner-only: deps_or_manifest_change, out_of_scope_edit, heldout_access,
irreversible_or_external, delivery, budget_override, stop_clear.

## Merge (CAS)

`git update-ref base new old` — succeeds only if base still equals `old`.
Mismatch -> `MergeError` -> re-baseline.

## Verification report

Provisional only. Includes `bundle_sha256`, `integrity_ok`, `metrics`,
`decision`, `disclaimer`, `d2_mode="D2-A"`.