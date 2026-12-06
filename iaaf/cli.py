"""IAAF command-line interface.

Commands: run, status, inspect, verify. Exit codes documented in --help.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from iaaf.orchestrator import (
    Config, Orchestrator,
    EXIT_OK, EXIT_PREFLIGHT, EXIT_PROVIDER, EXIT_INTEGRITY, EXIT_SCOPE, EXIT_MERGE,
)
from iaaf.context.events import recover
from iaaf.verification.manifest import build_manifest
from iaaf.verification.integrity import ArtifactIntegrity
from iaaf.providers.base import ProviderUnavailable

EPILOG = """\
exit codes:
  0  success
  2  preflight/validation error
  3  provider unavailable (fail closed)
  4  budget exhausted
  5  evaluator integrity failure
  6  scope violation
  7  CAS merge failure
"""


def _cfg(args) -> Config:
    provider_configs = None
    if getattr(args, "provider_config", None):
        provider_configs = json.loads(Path(args.provider_config).read_text())
    anchor = None
    anchor_mode = 0
    mode = getattr(args, "anchor_mode", "disabled")
    if mode == "mock":
        from iaaf.anchor.local_mock import LocalMockAnchor
        from iaaf.anchor.mode import AnchorMode
        anchor = LocalMockAnchor(Path(args.repo) / ".iaaf" / "anchor")
        anchor_mode = int(AnchorMode.MOCK)
    elif mode == "external":
        from iaaf.anchor.remote import HttpRemoteAnchor, RemoteConfig
        from iaaf.anchor.mode import AnchorMode
        endpoint = getattr(args, "anchor_endpoint", None)
        anchor = HttpRemoteAnchor(RemoteConfig(endpoint) if endpoint else None)
        anchor_mode = int(AnchorMode.EXTERNAL_REQUIRED)
    return Config(
        repo=Path(args.repo), target=args.target, eval_entry=args.eval,
        direction=args.direction, delta_min=args.delta_min,
        epsilon0=args.epsilon0, rounds=args.rounds,
        eval_timeout_s=args.timeout, seeds=args.seeds,
        deterministic=args.deterministic, provider_name=args.provider,
        dry_run=args.dry_run, provider_configs=provider_configs,
        anchor_mode=anchor_mode, anchor=anchor,
    )


def cmd_run(args) -> int:
    try:
        orch = Orchestrator(_cfg(args))
        result = orch.run()
    except ProviderUnavailable as e:
        print(f"error: {e}", file=sys.stderr)
        return EXIT_PROVIDER
    except (RuntimeError, FileNotFoundError) as e:
        print(f"preflight error: {e}", file=sys.stderr)
        return EXIT_PREFLIGHT
    print(json.dumps(result, indent=2))
    return EXIT_OK


def cmd_status(args) -> int:
    events = Path(args.repo) / ".iaaf" / "events.jsonl"
    res = recover(events)
    counts: dict = {}
    for ev in res.events:
        counts[ev.type] = counts.get(ev.type, 0) + 1
    print(json.dumps({"events": str(events), "counts": counts,
                      "truncated": res.truncated,
                      "synthesized": len(res.synthesized)}, indent=2))
    return EXIT_OK


def cmd_inspect(args) -> int:
    events = Path(args.repo) / ".iaaf" / "events.jsonl"
    res = recover(events)
    for ev in res.events:
        if args.round and ev.round_id != args.round:
            continue
        print(ev.to_json())
    for s in res.synthesized:
        print(s.to_json())
    return EXIT_OK


def cmd_verify(args) -> int:
    repo = Path(args.repo)
    baseline_file = repo / ".iaaf" / "baseline.json"
    if not baseline_file.exists():
        print("no baseline; run 'iaaf run' first", file=sys.stderr)
        return EXIT_PREFLIGHT
    baseline = json.loads(baseline_file.read_text())
    man = build_manifest(repo / args.eval, exclude=[args.target])
    ok = ArtifactIntegrity().verify(man.bundle_sha256,
                                    baseline["bundle_sha256"]).ok
    print(json.dumps({"bundle_sha256": man.bundle_sha256,
                      "expected": baseline["bundle_sha256"],
                      "integrity_ok": ok,
                      "scope": "artifact_integrity_only"}, indent=2))
    return EXIT_OK if ok else EXIT_INTEGRITY


def cmd_providers(args) -> int:
    from iaaf.providers.discovery import discover
    configs = json.loads(Path(args.config).read_text()) if args.config else []
    print(json.dumps([vars(p) for p in discover(configs)], indent=2))
    return EXIT_OK


def cmd_anchor(args) -> int:
    from iaaf.anchor.local_mock import LocalMockAnchor
    from iaaf.anchor import anchor_events, verify_anchored
    anchor = LocalMockAnchor(args.anchor_dir)
    events = Path(args.repo) / ".iaaf" / "events.jsonl"
    if args.action == "submit":
        cp = anchor_events(anchor, events)
        print(json.dumps({"submitted": cp.to_dict(), "mock": True}, indent=2))
        return EXIT_OK
    # verify
    cp = anchor.latest()
    ok = verify_anchored(anchor, cp, events)
    print(json.dumps({"checkpoint": cp.to_dict(), "events_match": ok,
                      "mock": True}, indent=2))
    return EXIT_OK if ok else EXIT_INTEGRITY


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="iaaf", description="IAAF autonomous experimentation (D2-A provisional).",
                                epilog=EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)

    def common(sp):
        sp.add_argument("--repo", default=".")
        sp.add_argument("--target", default="target.py")
        sp.add_argument("--eval", default="eval.py")
        sp.add_argument("--direction", default="higher", choices=["higher", "lower"])
        sp.add_argument("--delta-min", type=float, default=0.5)
        sp.add_argument("--epsilon0", type=float, default=1e-9)
        sp.add_argument("--rounds", type=int, default=50)
        sp.add_argument("--timeout", type=int, default=60)
        sp.add_argument("--seeds", type=int, default=3)
        sp.add_argument("--deterministic", action="store_true")
        sp.add_argument("--provider", default="mock")
        sp.add_argument("--provider-config", default=None,
                        help="JSON file: list of {name,argv,probe,capabilities}")
        sp.add_argument("--anchor-mode", default="disabled",
                        choices=["disabled", "mock", "external"])
        sp.add_argument("--anchor-endpoint", default=None,
                        help="external anchor HTTP endpoint (mode=external)")

    sp = sub.add_parser("run", help="run the experiment loop")
    common(sp)
    sp.add_argument("--dry-run", action="store_true", help="preflight and plan only, no target changes")
    sp.set_defaults(func=cmd_run)

    sp = sub.add_parser("providers", help="discover configured providers")
    sp.add_argument("--config", default=None, help="JSON file of provider configs")
    sp.set_defaults(func=cmd_providers)

    sp = sub.add_parser("anchor", help="submit/verify audit anchor (MOCK)")
    sp.add_argument("--repo", default=".")
    sp.add_argument("--anchor-dir", default=".iaaf/anchor")
    sp.add_argument("action", choices=["submit", "verify"])
    sp.set_defaults(func=cmd_anchor)

    sp = sub.add_parser("status", help="summarize events.jsonl")
    sp.add_argument("--repo", default=".")
    sp.set_defaults(func=cmd_status)

    sp = sub.add_parser("inspect", help="print raw events")
    sp.add_argument("--repo", default=".")
    sp.add_argument("--round", default=None)
    sp.set_defaults(func=cmd_inspect)

    sp = sub.add_parser("verify", help="artifact integrity check of evaluator bundle")
    sp.add_argument("--repo", default=".")
    sp.add_argument("--eval", default="eval.py")
    sp.add_argument("--target", default="target.py")
    sp.set_defaults(func=cmd_verify)
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())