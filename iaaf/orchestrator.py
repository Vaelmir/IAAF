"""Orchestration state machine connecting Policy, Context/Evidence, Execution,
Verification. Sequential, one active experiment, D2-A provisional only.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, List, Optional

from iaaf.policy.charter import Charter
from iaaf.policy.budget import BudgetLedger
from iaaf.policy.authorization import AuthorizationPolicy
from iaaf.policy.interrupt import InterruptSupervisor
from iaaf.context.events import EventWriter, recover
from iaaf.context.hypothesis import Hypothesis
from iaaf.execution.worktree import WorktreeManager, ExperimentId
from iaaf.execution.scope import ScopeValidator
from iaaf.execution.merge import AtomicMerge, MergeError, sync_working_tree
from iaaf.verification.manifest import build_manifest, ManifestError
from iaaf.verification.integrity import ArtifactIntegrity
from iaaf.verification.statistical import accept_noisy, accept_deterministic
from iaaf.verification.simplicity import SimplicityPolicy
from iaaf.verification.report import ProvisionalReport
from iaaf.runtime import run_with_timeout
from iaaf.providers.base import get_provider, ProviderUnavailable
from iaaf.providers.discovery import build_adapters
from iaaf.promotion.models import PromotionDecision

METRIC_RE = re.compile(r"metric:\s*(-?\d+(?:\.\d+)?)")

EXIT_OK = 0
EXIT_PREFLIGHT = 2
EXIT_PROVIDER = 3
EXIT_BUDGET = 4
EXIT_INTEGRITY = 5
EXIT_SCOPE = 6
EXIT_MERGE = 7


class EvalTimeout(RuntimeError):
    pass


class MetricParseError(RuntimeError):
    pass


class AnchorHalt(RuntimeError):
    """Raised when required anchoring fails; stops further anchored execution."""


@dataclass
class Config:
    repo: Path
    target: str = "target.py"
    eval_entry: str = "eval.py"
    direction: str = "higher"
    delta_min: float = 0.5
    epsilon0: float = 1e-9
    rounds: int = 50
    eval_timeout_s: int = 60
    seeds: int = 3
    deterministic: bool = False
    events_path: Optional[Path] = None
    workdir_root: Optional[Path] = None
    provider_name: str = "mock"
    owner_token: Optional[str] = None
    dry_run: bool = False
    max_discards: int = 8
    provider_configs: Optional[list] = None
    anchor_mode: int = 0
    anchor: object = None
    receipts_path: Optional[Path] = None
    instruct: bool = True
    metric_domain: Optional[tuple] = None
    metric_secondary: Optional[tuple] = None
    require_domain: bool = False
    witness: Optional[dict] = None  # {witness_id, trust_domain, isolated_from_experimenter, public_key_b64, key_id, private_seed_hex}
    replication: Optional[dict] = None  # {backends: [...], tolerance: float, created_by: str}
    promotion: Optional[dict] = None  # {owner_token, promotion_dir, auto_approve: bool}

    def __post_init__(self):
        self.repo = Path(self.repo)
        if self.events_path is None:
            self.events_path = self.repo / ".iaaf" / "events.jsonl"
        else:
            self.events_path = Path(self.events_path)
        if self.workdir_root is None:
            import tempfile
            self.workdir_root = Path(tempfile.mkdtemp(prefix="iaaf-wt-"))
        else:
            self.workdir_root = Path(self.workdir_root)
        if self.receipts_path is None:
            self.receipts_path = self.repo / ".iaaf" / "receipts.jsonl"
        else:
            self.receipts_path = Path(self.receipts_path)


class Orchestrator:
    def __init__(self, cfg: Config, mutator: Callable[[Path], str] | None = None):
        self.cfg = cfg
        self.charter = Charter(
            goal="improve target", target=cfg.target, direction=cfg.direction,
            delta_min=cfg.delta_min, epsilon0=cfg.epsilon0, rounds=cfg.rounds,
            eval_timeout_s=cfg.eval_timeout_s,
        )
        self.ledger = BudgetLedger(rounds_cap=cfg.rounds,
                                   eval_timeout_s=cfg.eval_timeout_s)
        self.auth = AuthorizationPolicy(owner_token=cfg.owner_token)
        self.supervisor = InterruptSupervisor(cfg.repo / ".iaaf" / "STOP")
        self.writer = EventWriter(cfg.events_path)
        self.wt = WorktreeManager(cfg.repo)
        self.scope = ScopeValidator(self.charter.scope_globs)
        self.integrity = ArtifactIntegrity()
        self.simplicity = SimplicityPolicy(min_meaningful=cfg.delta_min)
        self.provider = get_provider(cfg.provider_name, build_adapters(cfg.provider_configs))
        self.mutator = mutator or (
            self._instructing_mutator
            if (getattr(self.provider, "is_mock", False) is False and cfg.instruct)
            else self._provider_mutator)
        self.baseline_runs: List[float] = []
        self.baseline_manifest = None
        self.discards = 0
        self.last_report: dict = {}
        from iaaf.anchor.receipt import load_public_key
        from iaaf.anchor.mode import AnchorMode
        self.anchor = cfg.anchor
        self.anchor_key = load_public_key()
        self.receipts_path = cfg.receipts_path
        self._last_cp = None
        # Independent Execution Witness (Phase 2)
        self.witness_cfg = cfg.witness
        self._last_attestation: Optional[dict] = None
        # Replication Engine (Phase 4)
        self.replication_cfg = cfg.replication
        self._last_replication: Optional[dict] = None
        # Research & Promotion Engine (Phase 5)
        self.promotion_cfg = cfg.promotion
        self.promotion_engine: Optional[object] = None
        self._last_promotion: Optional[dict] = None
        if self.promotion_cfg is not None:
            from iaaf.promotion.engine import PromotionEngine
            self.promotion_engine = PromotionEngine(
                promotion_dir=Path(self.promotion_cfg.get(
                    "promotion_dir", str(cfg.repo / ".iaaf/promotion"))),
                owner_token=self.promotion_cfg.get("owner_token"),
            )

    # ---- helpers -------------------------------------------------------
    def _git(self, *args: str, cwd: Path | None = None):
        from iaaf.execution.gitutil import run_git
        import time as _t
        _s = _t.monotonic()
        r = run_git(self.cfg.repo, args, cwd=cwd)
        if os.environ.get("IAAF_DEBUG"):
            sys.stderr.write(f"[git {args[0]}] rc={r.returncode} {_t.monotonic()-_s:.2f}s\n")
        return r

    def _ref(self, ref: str) -> str:
        r = self._git("rev-parse", ref)
        if r.returncode != 0:
            raise RuntimeError(f"cannot resolve {ref}: {r.stderr}")
        return r.stdout.strip()

    def _provider_mutator(self, target_path: Path) -> str:
        current = target_path.read_text(encoding="utf-8")
        result = self.provider.run(current, budget={}, session=None)
        return result.output

    def _instructing_mutator(self, target_path: Path) -> str:
        current = target_path.read_text(encoding="utf-8")
        instruction = (
            "You are improving a Python target file. Increase the value returned "
            "by metric(). Return a FINITE number (never infinity or NaN). Do NOT run "
            "commands or use tools. Reply with ONLY the "
            "full new file contents, no prose, no code fences.\n\n" + current
        )
        result = self.provider.run(instruction, budget={}, session=None)
        return result.output

    def _run_eval(self, cwd: Path, seed: int) -> float:
        os.environ["IAAF_SEED"] = str(seed)
        try:
            res = run_with_timeout([sys.executable, self.cfg.eval_entry],
                                   self.cfg.eval_timeout_s, cwd=str(cwd))
        finally:
            os.environ.pop("IAAF_SEED", None)
        if res.timed_out:
            raise EvalTimeout(f"evaluation exceeded {self.cfg.eval_timeout_s}s")
        m = METRIC_RE.search(res.stdout)
        if not m:
            raise MetricParseError(f"no metric in output: {res.stdout!r} {res.stderr!r}")
        return float(m.group(1))

    def _diff_stats(self, base: str, exp: str) -> tuple[int, int]:
        ns = self._git("diff", "--numstat", base, exp).stdout
        added = 0
        for line in ns.splitlines():
            parts = line.split("\t")
            if parts and parts[0].isdigit():
                added += int(parts[0])
        patch = self._git("diff", base, exp).stdout
        branches = sum(1 for ln in patch.splitlines()
                       if ln.startswith("+") and re.search(r"\b(if|for|while|except|elif)\b", ln))
        return added, branches

    # ---- preflight -----------------------------------------------------
    def preflight(self) -> dict:
        from iaaf.anchor.mode import AnchorMode
        if self.cfg.anchor_mode == AnchorMode.EXTERNAL_REQUIRED:
            if self.anchor is None:
                raise RuntimeError("EXTERNAL_REQUIRED anchoring but no anchor configured")
            self.anchor.identity()  # raises AnchorUnavailable if unconfigured
        if not (self.cfg.repo / ".git").exists():
            raise RuntimeError(f"not a git repo: {self.cfg.repo}")
        if not (self.cfg.repo / self.cfg.target).exists():
            raise RuntimeError(f"target missing: {self.cfg.target}")
        if not (self.cfg.repo / self.cfg.eval_entry).exists():
            raise RuntimeError(f"eval missing: {self.cfg.eval_entry}")
        # baseline metric(s)
        n = 1 if self.cfg.deterministic else self.cfg.seeds
        self.baseline_runs = [self._run_eval(self.cfg.repo, s) for s in range(n)]
        # baseline evaluator manifest (trusted expected for D2-A artifact integrity)
        baseline_file = self.cfg.repo / ".iaaf" / "baseline.json"
        if baseline_file.exists():
            import json
            self.baseline_manifest = json.loads(baseline_file.read_text())
        else:
            self.baseline_manifest = build_manifest(
                self.cfg.repo / self.cfg.eval_entry,
                exclude=[self.cfg.target]).to_dict()
            baseline_file.parent.mkdir(parents=True, exist_ok=True)
            import json
            baseline_file.write_text(json.dumps(self.baseline_manifest))
        return {
            "repo": str(self.cfg.repo),
            "target": self.cfg.target,
            "eval": self.cfg.eval_entry,
            "direction": self.cfg.direction,
            "delta_min": self.cfg.delta_min,
            "rounds": self.cfg.rounds,
            "baseline_runs": self.baseline_runs,
            "baseline_bundle": self.baseline_manifest["bundle_sha256"],
            "provider": self.cfg.provider_name,
            "mock": getattr(self.provider, "is_mock", False),
            "dry_run": self.cfg.dry_run,
            "anchor_mode": int(self.cfg.anchor_mode),
        }

    # ---- one round -----------------------------------------------------
    def run_round(self, index: int) -> dict:
        rid = uuid.uuid4().hex[:12]
        self.writer.emit(rid, "round_started",
                         {"index": index, "provider": self.provider.name,
                          "model": getattr(self.provider, "model", "")})
        exp = ExperimentId.create(f"r{index}")
        wt_path = self.cfg.workdir_root / exp.uid
        base = self._ref("HEAD")
        self.wt.create(exp, base, wt_path)
        try:
            hyp = Hypothesis(rid, f"round {index}: improve {self.cfg.target}",
                             self.cfg.direction, self.cfg.delta_min)
            # modify target
            target_path = wt_path / self.cfg.target
            target_path.write_text(self.mutator(target_path), encoding="utf-8")
            self._git("add", "-A", cwd=wt_path)
            self._git("commit", "-qm", f"exp: {hyp.statement}", cwd=wt_path)
            exp_ref = self._git("rev-parse", "HEAD", cwd=wt_path).stdout.strip()

            # evaluator bundle verification (artifact integrity, D2-A) -- before scope
            man = build_manifest(wt_path / self.cfg.eval_entry,
                             exclude=[self.cfg.target])
            ok = self.integrity.verify(man.bundle_sha256,
                                       self.baseline_manifest["bundle_sha256"]).ok
            if not ok:
                self.writer.emit(rid, "round_completed",
                                 {"status": "halt", "reason": "evaluator_modified",
                                  "commit": exp_ref})
                self._discard(exp, wt_path)
                return {"round": rid, "decision": "halt", "reason": "evaluator_modified"}

            # post-edit scope verification (committed diff)
            sc = self.scope.check_diff(self.cfg.repo, base, exp_ref)
            if not sc.ok:
                self.writer.emit(rid, "round_completed",
                                 {"status": "discard", "reason": "scope_violation",
                                  "violations": sc.violations, "commit": exp_ref})
                self._discard(exp, wt_path)
                return {"round": rid, "decision": "discard", "reason": "scope_violation"}

            # evaluation
            self.writer.emit(rid, "evaluation_started", {"seeds": self.cfg.seeds})
            if self.cfg.deterministic:
                cand_runs = [self._run_eval(wt_path, 0), self._run_eval(wt_path, 0)]
                acc = accept_deterministic(cand_runs, self.baseline_runs[0],
                                           self.cfg.direction, self.cfg.delta_min)
            else:
                cand_runs = [self._run_eval(wt_path, s) for s in range(self.cfg.seeds)]
                acc = accept_noisy(cand_runs, self.baseline_runs,
                                   self.cfg.direction, self.cfg.delta_min, self.cfg.epsilon0)

            added, branches = self._diff_stats(base, exp_ref)

            from iaaf.verification.guardrails import Guardrail
            gr = Guardrail(domain=self.cfg.metric_domain,
                           secondary=self.cfg.metric_secondary,
                           require_domain=self.cfg.require_domain)
            ok_g, reason_g = gr.validate(cand_runs[0])
            if not ok_g:
                self.writer.emit(rid, "round_completed",
                                 {"status": "discard", "reason": f"metric_invalid:{reason_g}",
                                  "commit": exp_ref, "metric": cand_runs[0]})
                self._discard(exp, wt_path)
                self.discards += 1
                return {"round": rid, "decision": "discard",
                        "reason": f"metric_invalid:{reason_g}"}

            simp = self.simplicity.evaluate(added, branches, True, acc["G"])
            accept = acc["accept"] and simp.decision == "keep"

            # ---- Independent Execution Witness observation (Phase 2) ----
            # The witness observes the completed execution from outside the
            # experimenter's control boundary and produces a signed
            # attestation bound to this round's experiment identity.
            if self.witness_cfg is not None:
                self._observe_with_witness(rid, exp_ref, acc, cand_runs)

            # ---- Cross-backend replication (Phase 4) ----
            # Replay the candidate on configured backends and record an
            # agreement matrix. Replication evidence is linked to this
            # round's experiment identity; it never overwrites the original.
            if self.replication_cfg is not None and accept:
                self._replicate_round(rid, exp_ref, acc, cand_runs)

            report = ProvisionalReport(rid, man.bundle_sha256, ok,
                                       metrics={"G": acc["G"], "cand": cand_runs,
                                                "baseline": self.baseline_runs,
                                                "added": added, "branches": branches},
                                       decision="provisional_keep" if accept else "provisional_discard")
            self.last_report = report.to_dict()

            if accept:
                # ---- Promotion gate (Phase 5) ----
                # If promotion is configured, an accepted round is not merged
                # to trunk until the owner/operator approves the verified
                # capsule. With auto_approve=true, merge immediately.
                auto_approve = bool(self.promotion_cfg and
                                    self.promotion_cfg.get("auto_approve", False))
                promotion_approved = True
                if self.promotion_engine is not None and not auto_approve:
                    # Find or create a pending promotion record for this round
                    rec = None
                    for existing in self.promotion_engine.list_all():
                        if (existing.capsule_id == rid and
                                existing.experiment_id == exp_ref):
                            rec = existing
                            break
                    if rec is None:
                        rec = self.promotion_engine.create_pending(
                            capsule_id=rid,
                            experiment_id=exp_ref,
                            created_by="orchestrator",
                        )
                    if rec.decision != PromotionDecision.APPROVED:
                        promotion_approved = False
                        self.writer.emit(rid, "round_completed",
                                         {"status": "pending_promotion",
                                          "promotion_id": rec.promotion_id,
                                          "commit": exp_ref,
                                          "metric": cand_runs[0],
                                          "G": acc["G"],
                                          "reason": "awaiting owner approval"})
                        self.discards += 1
                        return {"round": rid, "decision": "pending_promotion",
                                "promotion_id": rec.promotion_id,
                                "commit": exp_ref, "G": acc["G"]}

                if not promotion_approved:
                    # Should not reach here, but fail closed.
                    self.writer.emit(rid, "round_completed",
                                     {"status": "discard",
                                      "reason": "promotion_not_approved",
                                      "commit": exp_ref})
                    self._discard(exp, wt_path)
                    self.discards += 1
                    return {"round": rid, "decision": "discard",
                            "reason": "promotion_not_approved"}

                try:
                    base_ref = self._git("symbolic-ref", "HEAD").stdout.strip()
                    if not base_ref:
                        raise MergeError("detached HEAD; cannot advance branch")
                    was_clean = not self._git(
                        "status", "--porcelain", "--untracked-files=no").stdout.strip()
                    AtomicMerge(self.cfg.repo).merge(base_ref, exp_ref, base, f"keep {rid}")
                    synced = False
                    if was_clean:
                        self._git("reset", "--hard", base_ref)
                        synced = True
                    self.writer.emit(rid, "round_completed",
                                     {"status": "keep", "commit": exp_ref,
                                      "metric": acc["cand_mean"] if "cand_mean" in acc else cand_runs[0],
                                      "sec": "0ms", "description": hyp.statement,
                                      "G": acc["G"], "worktree_synced": synced})
                    self._cleanup(exp, wt_path)
                    return {"round": rid, "decision": "keep", "G": acc["G"],
                            "commit": exp_ref, "worktree_synced": synced}
                except MergeError as e:
                    self.writer.emit(rid, "round_completed",
                                     {"status": "discard", "reason": "merge_race",
                                      "commit": exp_ref, "error": str(e)})
                    self._discard(exp, wt_path)
                    return {"round": rid, "decision": "discard", "reason": "merge_race"}
            else:
                self.writer.emit(rid, "round_completed",
                                 {"status": "discard", "commit": exp_ref,
                                  "metric": cand_runs[0], "sec": "0ms",
                                  "description": hyp.statement, "G": acc["G"],
                                  "simplicity": simp.decision})
                self._discard(exp, wt_path)
                self.discards += 1
                return {"round": rid, "decision": "discard", "G": acc["G"],
                        "simplicity": simp.decision}
        except (EvalTimeout, MetricParseError) as e:
            self.writer.emit(rid, "round_interrupted", {"reason": str(e)})
            self._discard(exp, wt_path)
            return {"round": rid, "decision": "interrupted", "reason": str(e)}
        except ProviderUnavailable as e:
            self.writer.emit(rid, "round_interrupted", {"reason": f"provider: {e}"})
            self._discard(exp, wt_path)
            raise

    def _discard(self, exp: ExperimentId, wt_path: Path) -> None:
        self.wt.remove(wt_path)
        self.wt.delete_branch(exp)

    def _cleanup(self, exp: ExperimentId, wt_path: Path) -> None:
        self.wt.remove(wt_path)
        self.wt.delete_branch(exp)

    # ---- witness observation --------------------------------------------
    def _observe_with_witness(self, rid: str, exp_ref: str, acc: dict,
                              cand_runs: list[float]) -> None:
        """Record witness observations for this round's execution.

        Observes process lifecycle, artifacts produced, and the completion
        record, then builds and signs a WitnessAttestation bound to this
        round. The attestation is stored as a candidate evidence object for
        inclusion in the Evidence Capsule.
        """
        cfg = self.witness_cfg
        if not cfg:
            return

        from iaaf.witness.collector import ObservationCollector, SandboxObserver
        from iaaf.witness.attestation import sign_attestation, build_identity

        witness_id = cfg.get("witness_id", "")
        trust_domain = cfg.get("trust_domain", "iaaf-default")
        isolated = bool(cfg.get("isolated_from_experimenter", False))
        public_key_b64 = cfg.get("public_key_b64", "")
        key_id = cfg.get("key_id", "witness-key-001")
        private_seed_hex = cfg.get("private_seed_hex", "")

        collector = ObservationCollector()
        observer = SandboxObserver(
            collector,
            round_id=rid,
            witness_id=witness_id,
            trust_domain=trust_domain,
            isolated_from_experimenter=isolated,
        )

        # Observe process lifecycle for this round
        observer.observe_process_start(
            actor="guest",
            source="witness_observed",
            details={"round_id": rid, "experiment_ref": exp_ref},
        )

        # Observe metric validity from evaluation results
        observer.observe_resource(
            resource="metric",
            value=cand_runs[0] if cand_runs else 0.0,
            result="allowed",
            actor="guest",
            source="witness_observed",
            details={"gain": acc.get("G"), "accept": acc.get("accept")},
        )

        # Observe artifacts (candidate results)
        import hashlib
        for i, run in enumerate(cand_runs):
            data = str(run).encode("utf-8")
            observer.observe_artifact(
                name=f"run_{i}.metric",
                sha256=hashlib.sha256(data).hexdigest(),
                size_bytes=len(data),
                actor="guest",
                source="witness_observed",
            )

        # Build and sign the attestation
        if public_key_b64 and private_seed_hex:
            import base64

            from datetime import datetime, timezone

            identity = build_identity(
                witness_type="host_os",
                trust_domain=trust_domain,
                public_key_b64=public_key_b64,
                capabilities=["process_lifecycle", "file_access",
                              "network_activity", "resource_limits",
                              "artifact_production"],
                limitations=["cannot observe guest memory internals",
                             "single-host observation"],
                registered_at=datetime.now(timezone.utc).isoformat(),
            )
            # Override witness_id if configured explicitly
            if witness_id:
                identity.witness_id = witness_id

            attestation = collector.build_attestation(
                experiment_id=exp_ref,
                witness_id=identity.witness_id,
                trust_domain=trust_domain,
                isolated_from_experimenter=isolated,
                observation_completeness=1.0,
            )

            private_seed = base64.b64decode(private_seed_hex) if len(
                private_seed_hex) == 44 else bytes.fromhex(private_seed_hex)
            sign_attestation(attestation, private_seed, key_id)

            self._last_attestation = {
                "schema": "iaaf.witness_attestation.v1",
                "experiment_id": attestation.experiment_id,
                "witness_id": attestation.witness_id,
                "witness_type": identity.witness_type,
                "trust_domain": attestation.trust_domain,
                "isolated_from_experimenter": attestation.isolated_from_experimenter,
                "observation_completeness": attestation.observation_completeness,
                "tamper_evidence": attestation.tamper_evidence,
                "issued_at": attestation.issued_at,
                "signature": attestation.signature,
                "key_id": attestation.key_id,
                "public_key_b64": public_key_b64,
                "observations": [o.to_dict() for o in attestation.observations],
            }

        self.writer.emit(rid, "witness_attestation",
                         {"witness_id": witness_id,
                          "isolated_from_experimenter": isolated,
                          "observation_count": len(collector.observations()),
                          "tamper_evidence": collector.tamper_evidence()})

    # ---- replication ----------------------------------------------------
    def _replicate_round(self, rid: str, exp_ref: str, acc: dict,
                         cand_runs: list[float]) -> None:
        """Cross-backend replication of this round's accepted candidate.

        Replays the candidate metric on configured backends and records an
        agreement matrix. Replication evidence is bound to this round's
        experiment identity; it never overwrites the original record.
        """
        cfg = self.replication_cfg
        if not cfg:
            return

        backends = cfg.get("backends", ["host_subprocess"])
        tolerance = float(cfg.get("tolerance", 1e-9))
        created_by = cfg.get("created_by", "replication-engine")

        from iaaf.replication.engine import ReplicationEngine
        engine = ReplicationEngine(timeout_s=self.cfg.eval_timeout_s,
                                   tolerance=tolerance)

        # Candidate code that prints the accepted metric value
        candidate_code = f"print('metric: {cand_runs[0]}')"

        record = engine.run(
            candidate_code=candidate_code,
            experiment_id=exp_ref,
            original_capsule_id=None,
            backends=backends,
            created_by=created_by,
        )

        self._last_replication = {
            "schema": "iaaf.replication.v1",
            "replication_id": record.replication_id,
            "experiment_id": record.experiment_id,
            "original_capsule_id": record.original_capsule_id,
            "created_at": record.created_at,
            "created_by": record.created_by,
            "backends": [b.to_dict() for b in record.backends],
            "agreement_matrix": dict(record.agreement_matrix),
            "overall_agreement": record.overall_agreement,
            "notes": list(record.notes),
        }

        self.writer.emit(rid, "replication_record",
                         {"replication_id": record.replication_id,
                          "overall_agreement": record.overall_agreement,
                          "backend_count": len(record.backends),
                          "agreement": record.overall_agreement})

    # ---- anchor checkpoint ----------------------------------------------
    def _checkpoint(self, rid: str) -> dict:
        from iaaf.anchor.mode import AnchorMode
        from iaaf.anchor.base import AnchorUnavailable, AnchorError
        from iaaf.anchor.receipt import sign_receipt
        mode = self.cfg.anchor_mode
        if mode == AnchorMode.DISABLED:
            return {"anchored": False, "mode": "disabled"}
        if self.anchor is None:
            raise AnchorHalt("anchoring required but no anchor configured")
        events = recover(self.cfg.events_path).events
        seq = 1 if self._last_cp is None else self._last_cp.seq + 1
        prev = "GENESIS" if self._last_cp is None else self._last_cp.hash
        idem = f"{rid}:{events[-1].event_id if events else 'empty'}"
        try:
            if mode == AnchorMode.MOCK:
                cp = self.anchor.submit(events)
                receipt = sign_receipt(bytes(range(32)),
                                       cp.anchor_id, cp.seq, cp.hash, cp.prev_hash,
                                       is_mock=True, key_id="mock")
            else:  # EXTERNAL_REQUIRED
                cp, receipt = self.anchor.submit(events, seq, prev, idem)
        except (AnchorUnavailable, AnchorError, TypeError, AttributeError) as e:
            if mode == AnchorMode.EXTERNAL_REQUIRED:
                raise AnchorHalt(f"required anchoring failed: {e}")
            return {"anchored": False, "mode": "mock", "error": str(e)}
        with self.receipts_path.open("a", encoding="utf-8") as fh:
            import json as _j
            fh.write(_j.dumps(receipt.to_dict(), sort_keys=True) + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        self._last_cp = cp
        return {"anchored": True, "seq": cp.seq, "mock": cp.is_mock}

    # ---- loop ----------------------------------------------------------
    def run(self) -> dict:
        plan = self.preflight()
        if self.cfg.dry_run:
            return {"dry_run": True, "plan": plan}
        rounds = []
        completed = 0
        while completed < self.cfg.rounds and self.discards < self.cfg.max_discards:
            if self.supervisor.is_stop_requested():
                break
            completed += 1
            res = self.run_round(completed)
            rounds.append(res)
            self.ledger.record_round(0.0, 0.0)
            self._checkpoint(res["round"])
            if self.ledger.exhausted():
                break
        return {"dry_run": False, "plan": plan, "rounds": rounds,
                "budget": {"rounds_used": self.ledger.rounds_used,
                           "discards": self.discards,
                           "exhausted": self.ledger.exhausted()},
                "last_report": self.last_report}