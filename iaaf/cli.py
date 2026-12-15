"""IAAF command-line interface.

Commands: run, status, inspect, verify, capsule.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import sys
import zipfile
from pathlib import Path

from iaaf import capsule as capsule_mod
from iaaf.orchestrator import (
    Config, Orchestrator,
    EXIT_OK, EXIT_PREFLIGHT, EXIT_PROVIDER, EXIT_INTEGRITY, EXIT_SCOPE, EXIT_MERGE,
)
from iaaf.context.events import recover
from iaaf.verification.manifest import build_manifest
from iaaf.verification.integrity import ArtifactIntegrity
from iaaf.providers.base import ProviderUnavailable

CAPSULE_EPILOG = """\
Exit codes:
  0  success
  1  capsule error
  2  preflight/validation error
"""


def _parse_witness_key(args) -> bytes | None:
    """Parse the --witness-key argument into raw 32-byte Ed25519 public key.

    Accepts base64 (44 chars) or hex (64 chars). Returns None if not provided.
    """
    raw = getattr(args, "witness_key", None)
    if not raw:
        return None
    raw = raw.strip()
    try:
        if len(raw) == 44:
            return base64.b64decode(raw, validate=True)
        return bytes.fromhex(raw)
    except Exception:
        print(f"error: invalid witness key (expected base64 or hex): {raw!r}",
              file=sys.stderr)
        return None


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


# ---- Capsule commands ---------------------------------------------------

def cmd_capsule_create(args) -> int:
    """Create an Evidence Capsule from an experiment directory."""
    exp_dir = Path(args.experiment)
    if not exp_dir.is_dir():
        print(f"error: experiment directory not found: {exp_dir}", file=sys.stderr)
        return 1

    meta_file = exp_dir / "experiment.json"
    if not meta_file.exists():
        print(f"error: experiment.json not found in {exp_dir}", file=sys.stderr)
        return 1

    with open(meta_file, "r", encoding="utf-8") as f:
        meta = json.load(f)

    experiment_id = meta.get("experiment_id") or capsule_mod._new_id()
    sealed_by = meta.get("sealed_by", "iaaf-cli")
    disclaimer = meta.get("disclaimer",
        "PROVISIONAL (v0.1.10-alpha). Artifact integrity verified. "
        "No independent execution witness. Confidentiality not claimed. "
        "No universal isolation guarantee.")

    charter = meta.get("charter", {
        "schema": "iaaf.charter.v1",
        "experiment_id": experiment_id,
        "issued_by": sealed_by,
        "issued_at": capsule_mod._now_utc(),
        "goal": meta.get("goal", "Demonstration experiment"),
        "target": meta.get("target", "target.py"),
        "direction": meta.get("direction", "higher"),
        "delta_min": meta.get("delta_min", 0.5),
        "epsilon0": meta.get("epsilon0", 1e-9),
        "rounds_cap": meta.get("rounds_cap", 1),
        "eval_timeout_s": meta.get("eval_timeout_s", 60),
        "scope_globs": ["target.*"],
        "heldout_access": False,
        "network_allowed": False,
        "clipboard_allowed": False,
        "witness_required": False,
        "signature": "",
        "key_id": "",
    })
    grant = meta.get("grant", {
        "schema": "iaaf.grant.v1",
        "grant_id": capsule_mod._new_id(),
        "experiment_id": experiment_id,
        "agent_id": meta.get("agent_id", "demo-agent"),
        "issued_by": sealed_by,
        "issued_at": capsule_mod._now_utc(),
        "expires_at": None,
        "actions_allowed": ["edit_target", "run_evaluator"],
        "actions_owner_required": [],
        "revocation_list_hash": "",
        "signature": "",
        "key_id": "",
    })

    claims = []
    for c in meta.get("claims", []):
        claims.append(capsule_mod.Claim(
            claim_id=c.get("claim_id", capsule_mod._new_id()),
            experiment_id=experiment_id,
            proposition=c["proposition"],
            scope=c["scope"],
            required_evidence_types=list(c.get("required_evidence_types", [])),
            required_assurance_levels=dict(c.get("required_assurance_levels", {})),
            verification_procedure=c["verification_procedure"],
            falsification_conditions=list(c.get("falsification_conditions", [])),
            known_limitations=list(c.get("known_limitations", [])),
            created_at=c.get("created_at", capsule_mod._now_utc()),
            created_by=c.get("created_by", sealed_by),
        ))

    evidence_references = []
    for e in meta.get("evidence_references", []):
        evidence_references.append(capsule_mod.EvidenceReference(
            claim_id=e["claim_id"],
            evidence_id=e["evidence_id"],
            evidence_type=e["evidence_type"],
            supports=bool(e.get("supports", True)),
            sufficiency=e.get("sufficiency", "sufficient"),
            recorded_at=e.get("recorded_at", capsule_mod._now_utc()),
        ))

    evidence_objects = {}
    evidence_dir = exp_dir / "evidence"
    if evidence_dir.is_dir():
        for f in sorted(evidence_dir.iterdir()):
            if f.is_file() and f.suffix == ".json":
                with open(f, "r", encoding="utf-8") as fh:
                    obj = json.load(fh)
                evidence_id = capsule_mod._sha256_bytes(
                    capsule_mod._canonical_json(obj))
                evidence_objects[evidence_id] = obj

    artifact_files = {}
    artifacts_dir = exp_dir / "artifacts"
    if artifacts_dir.is_dir():
        for f in sorted(artifacts_dir.iterdir()):
            if f.is_file():
                artifact_files[f.name] = f.read_bytes()

    manifest = meta.get("artifact_manifest", {
        "schema": "iaaf.artifact.v1",
        "experiment_id": experiment_id,
        "artifacts": {},
        "declared_outputs": [],
        "missing_declared_outputs": [],
        "unexpected_outputs": [],
        "sealed_at": capsule_mod._now_utc(),
    })
    artifact_entries = {}
    for name, data in artifact_files.items():
        artifact_entries[name] = capsule_mod.ArtifactEntry(
            name=name,
            sha256=capsule_mod._sha256_bytes(data),
            size_bytes=len(data),
            role="experiment_artifact",
        ).to_dict()
    manifest["artifacts"] = artifact_entries
    manifest["declared_outputs"] = list(artifact_files.keys())
    manifest["sealed_at"] = capsule_mod._now_utc()

    # Key artifact_manifest by its content hash
    manifest_id = capsule_mod._sha256_bytes(capsule_mod._canonical_json(manifest))
    evidence_objects[manifest_id] = manifest
    assurance_verdicts = []
    for v in meta.get("assurance_verdicts", []):
        assurance_verdicts.append(capsule_mod.AssuranceVerdict(
            claim_id=v["claim_id"],
            dimension=v["dimension"],
            status=v["status"],
            evidence_references=list(v.get("evidence_references", [])),
            verification_procedure=v["verification_procedure"],
            limitations=list(v.get("limitations", [])),
            trusted_keys=list(v.get("trusted_keys", [])),
            determined_at=v.get("determined_at", capsule_mod._now_utc()),
            determined_by=v.get("determined_by", sealed_by),
        ))

    seed_hex = args.seed or os.environ.get("IAAF_DEMO_SEED", "")
    if not seed_hex:
        seed_hex = capsule_mod.generate_demo_seed().hex()
        print(f"warning: no --seed provided, using deterministic demo seed",
              file=sys.stderr)
    private_seed = bytes.fromhex(seed_hex)
    public_key = capsule_mod.ed25519.publickey(private_seed)
    key_id = args.key_id or "demo-key-001"

    capsule = capsule_mod.Capsule(
        schema=capsule_mod.SCHEMA_VERSION,
        capsule_id=capsule_mod._new_id(),
        experiment_id=experiment_id,
        sealed_at=capsule_mod._now_utc(),
        sealed_by=sealed_by,
        charter=charter,
        grant=grant,
        claims=claims,
        evidence_references=evidence_references,
        evidence_objects=evidence_objects,
        assurance_verdicts=assurance_verdicts,
        replication_records=[],
        signature="",
        key_id=key_id,
        disclaimer=disclaimer,
    )

    capsule_bytes = capsule_mod._canonical_json(capsule.to_dict())
    # Sign over the capsule WITHOUT the signature field (self-referential)
    signing_dict = {k: v for k, v in capsule.to_dict().items() if k != "signature"}
    signature = capsule_mod._sign(public_key, private_seed,
                                  capsule_mod._canonical_json(signing_dict))
    capsule.signature = signature

    signature_files = {key_id: signature}

    archive_data = capsule_mod.create_capsule_archive(
        capsule, evidence_files={}, artifact_files=artifact_files,
        signature_files=signature_files)

    out_path = Path(args.output)
    if out_path.suffix != capsule_mod.CAPSULE_EXTENSION:
        out_path = out_path.with_suffix(capsule_mod.CAPSULE_EXTENSION)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(archive_data)

    print(f"Created capsule: {out_path}")
    print(f"  Capsule ID:  {capsule.capsule_id}")
    print(f"  Experiment:  {experiment_id}")
    print(f"  Signer key:  {key_id}")
    print(f"  Artifacts:   {len(artifact_files)}")
    print(f"  Evidence:    {len(evidence_objects)}")
    return EXIT_OK


def cmd_capsule_seal(args) -> int:
    """Seal an Evidence Capsule from an experiment directory.

    Seal produces an immutable capsule: the signature is computed over the
    capsule content excluding the signature field, and the sealed capsule is
    packaged as a deterministic .iaaf archive. Unlike `create`, `seal` sets
    the disclaimer to a sealed-capsule default that emphasizes immutability
    and offline verification, and records sealed_by/sealed_at in the capsule.
    """
    exp_dir = Path(args.experiment)
    if not exp_dir.is_dir():
        print(f"error: experiment directory not found: {exp_dir}", file=sys.stderr)
        return 1

    meta_file = exp_dir / "experiment.json"
    if not meta_file.exists():
        print(f"error: experiment.json not found in {exp_dir}", file=sys.stderr)
        return 1

    with open(meta_file, "r", encoding="utf-8") as f:
        meta = json.load(f)

    experiment_id = meta.get("experiment_id") or capsule_mod._new_id()
    sealed_by = meta.get("sealed_by", "iaaf-cli")
    disclaimer = meta.get("disclaimer",
        "SEALED (v0.1.10-alpha). This capsule is immutable after sealing. "
        "Verification is offline and independent of the original experimenter. "
        "Assurance is claim-specific; no global security score is issued. "
        "Artifact integrity is verified; execution identity, isolation, "
        "measurement validity, reproducibility, and witness trustworthiness "
        "remain UNKNOWN without independent evidence.")

    charter = meta.get("charter", {
        "schema": "iaaf.charter.v1",
        "experiment_id": experiment_id,
        "issued_by": sealed_by,
        "issued_at": capsule_mod._now_utc(),
        "goal": meta.get("goal", "Sealed experiment"),
        "target": meta.get("target", "target.py"),
        "direction": meta.get("direction", "higher"),
        "delta_min": meta.get("delta_min", 0.5),
        "epsilon0": meta.get("epsilon0", 1e-9),
        "rounds_cap": meta.get("rounds_cap", 1),
        "eval_timeout_s": meta.get("eval_timeout_s", 60),
        "scope_globs": ["target.*"],
        "heldout_access": False,
        "network_allowed": False,
        "clipboard_allowed": False,
        "witness_required": False,
        "signature": "",
        "key_id": "",
    })
    grant = meta.get("grant", {
        "schema": "iaaf.grant.v1",
        "grant_id": capsule_mod._new_id(),
        "experiment_id": experiment_id,
        "agent_id": meta.get("agent_id", "demo-agent"),
        "issued_by": sealed_by,
        "issued_at": capsule_mod._now_utc(),
        "expires_at": None,
        "actions_allowed": ["edit_target", "run_evaluator"],
        "actions_owner_required": [],
        "revocation_list_hash": "",
        "signature": "",
        "key_id": "",
    })

    claims = []
    for c in meta.get("claims", []):
        claims.append(capsule_mod.Claim(
            claim_id=c.get("claim_id", capsule_mod._new_id()),
            experiment_id=experiment_id,
            proposition=c["proposition"],
            scope=c["scope"],
            required_evidence_types=list(c.get("required_evidence_types", [])),
            required_assurance_levels=dict(c.get("required_assurance_levels", {})),
            verification_procedure=c["verification_procedure"],
            falsification_conditions=list(c.get("falsification_conditions", [])),
            known_limitations=list(c.get("known_limitations", [])),
            created_at=c.get("created_at", capsule_mod._now_utc()),
            created_by=c.get("created_by", sealed_by),
        ))

    evidence_references = []
    for e in meta.get("evidence_references", []):
        evidence_references.append(capsule_mod.EvidenceReference(
            claim_id=e["claim_id"],
            evidence_id=e["evidence_id"],
            evidence_type=e["evidence_type"],
            supports=bool(e.get("supports", True)),
            sufficiency=e.get("sufficiency", "sufficient"),
            recorded_at=e.get("recorded_at", capsule_mod._now_utc()),
        ))

    evidence_objects = {}
    evidence_dir = exp_dir / "evidence"
    if evidence_dir.is_dir():
        for f in sorted(evidence_dir.iterdir()):
            if f.is_file() and f.suffix == ".json":
                with open(f, "r", encoding="utf-8") as fh:
                    obj = json.load(fh)
                evidence_id = capsule_mod._sha256_bytes(
                    capsule_mod._canonical_json(obj))
                evidence_objects[evidence_id] = obj

    artifact_files = {}
    artifacts_dir = exp_dir / "artifacts"
    if artifacts_dir.is_dir():
        for f in sorted(artifacts_dir.iterdir()):
            if f.is_file():
                artifact_files[f.name] = f.read_bytes()

    manifest = meta.get("artifact_manifest", {
        "schema": "iaaf.artifact.v1",
        "experiment_id": experiment_id,
        "artifacts": {},
        "declared_outputs": [],
        "missing_declared_outputs": [],
        "unexpected_outputs": [],
        "sealed_at": capsule_mod._now_utc(),
    })
    artifact_entries = {}
    for name, data in artifact_files.items():
        artifact_entries[name] = capsule_mod.ArtifactEntry(
            name=name,
            sha256=capsule_mod._sha256_bytes(data),
            size_bytes=len(data),
            role="experiment_artifact",
        ).to_dict()
    manifest["artifacts"] = artifact_entries
    manifest["declared_outputs"] = list(artifact_files.keys())
    manifest["sealed_at"] = capsule_mod._now_utc()

    manifest_id = capsule_mod._sha256_bytes(capsule_mod._canonical_json(manifest))
    evidence_objects[manifest_id] = manifest
    assurance_verdicts = []
    for v in meta.get("assurance_verdicts", []):
        assurance_verdicts.append(capsule_mod.AssuranceVerdict(
            claim_id=v["claim_id"],
            dimension=v["dimension"],
            status=v["status"],
            evidence_references=list(v.get("evidence_references", [])),
            verification_procedure=v["verification_procedure"],
            limitations=list(v.get("limitations", [])),
            trusted_keys=list(v.get("trusted_keys", [])),
            determined_at=v.get("determined_at", capsule_mod._now_utc()),
            determined_by=v.get("determined_by", sealed_by),
        ))

    seed_hex = args.seed or os.environ.get("IAAF_DEMO_SEED", "")
    if not seed_hex:
        seed_hex = capsule_mod.generate_demo_seed().hex()
        print("warning: no --seed provided, using deterministic demo seed",
              file=sys.stderr)
    private_seed = bytes.fromhex(seed_hex)
    public_key = capsule_mod.ed25519.publickey(private_seed)
    key_id = args.key_id or "demo-key-001"

    capsule = capsule_mod.Capsule(
        schema=capsule_mod.SCHEMA_VERSION,
        capsule_id=capsule_mod._new_id(),
        experiment_id=experiment_id,
        sealed_at=capsule_mod._now_utc(),
        sealed_by=sealed_by,
        charter=charter,
        grant=grant,
        claims=claims,
        evidence_references=evidence_references,
        evidence_objects=evidence_objects,
        assurance_verdicts=assurance_verdicts,
        replication_records=[],
        signature="",
        key_id=key_id,
        disclaimer=disclaimer,
    )

    capsule_bytes = capsule_mod._canonical_json(capsule.to_dict())
    signing_dict = {k: v for k, v in capsule.to_dict().items() if k != "signature"}
    signature = capsule_mod._sign(public_key, private_seed,
                                  capsule_mod._canonical_json(signing_dict))
    capsule.signature = signature

    signature_files = {key_id: signature}

    archive_data = capsule_mod.create_capsule_archive(
        capsule, evidence_files={}, artifact_files=artifact_files,
        signature_files=signature_files)

    out_path = Path(args.output)
    if out_path.suffix != capsule_mod.CAPSULE_EXTENSION:
        out_path = out_path.with_suffix(capsule_mod.CAPSULE_EXTENSION)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(archive_data)

    print(f"Sealed capsule: {out_path}")
    print(f"  Capsule ID:  {capsule.capsule_id}")
    print(f"  Experiment:  {experiment_id}")
    print(f"  Signer key:  {key_id}")
    print(f"  Sealed by:   {sealed_by}")
    print(f"  Artifacts:   {len(artifact_files)}")
    print(f"  Evidence:    {len(evidence_objects)}")
    return EXIT_OK


def cmd_capsule_verify(args) -> int:
    """Verify an Evidence Capsule offline against a trust policy."""
    capsule_path = Path(args.capsule)
    if not capsule_path.exists():
        print(f"error: capsule not found: {capsule_path}", file=sys.stderr)
        return 1

    policy_path = Path(args.trust_policy)
    if not policy_path.exists():
        print(f"error: trust policy not found: {policy_path}", file=sys.stderr)
        return 1

    try:
        trust_policy = capsule_mod.load_trust_policy(policy_path)
    except (json.JSONDecodeError, KeyError, ValueError) as e:
        print(f"error: invalid trust policy: {e}", file=sys.stderr)
        return 1

    try:
        archive_data = capsule_path.read_bytes()
        capsule, evidence_files, artifact_files, sig_by_key = \
            capsule_mod.extract_capsule_archive(archive_data)
    except (zipfile.BadZipFile, ValueError, KeyError, json.JSONDecodeError) as e:
        print(f"error: invalid capsule archive: {e}", file=sys.stderr)
        return 1

    report = capsule_mod.verify_capsule_integrity(
        capsule, evidence_files, artifact_files, trust_policy,
        witness_public_key=_parse_witness_key(args),
    )

    if args.format == "json":
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(capsule_mod.format_assurance_report(report))

    if report["overall_status"] == "VERIFIED":
        return EXIT_OK
    if report["overall_status"] in ("INFERRED", "UNKNOWN"):
        return 0
    return 1


def cmd_capsule_inspect(args) -> int:
    """Inspect capsule contents without verification."""
    import zipfile
    capsule_path = Path(args.capsule)
    if not capsule_path.exists():
        print(f"error: capsule not found: {capsule_path}", file=sys.stderr)
        return 1

    try:
        archive_data = capsule_path.read_bytes()
        capsule, evidence_files, artifact_files, sig_by_key = \
            capsule_mod.extract_capsule_archive(archive_data)
    except (ValueError, KeyError, json.JSONDecodeError) as e:
        print(f"error: invalid capsule archive: {e}", file=sys.stderr)
        return 1

    print(f"Capsule ID:   {capsule.capsule_id}")
    print(f"Experiment:   {capsule.experiment_id}")
    print(f"Schema:       {capsule.schema}")
    print(f"Sealed at:    {capsule.sealed_at}")
    print(f"Sealed by:    {capsule.sealed_by}")
    print(f"Signer key:   {capsule.key_id}")
    print(f"Claims:       {len(capsule.claims)}")
    print(f"Evidence:     {len(capsule.evidence_objects)}")
    print(f"Artifacts:    {len(artifact_files)}")
    print(f"Signatures:   {len(sig_by_key)}")
    print()
    print("Claims:")
    for c in capsule.claims:
        print(f"  - {c.claim_id}: {c.proposition}")
    print()
    print("Evidence objects:")
    for eid in sorted(capsule.evidence_objects):
        print(f"  - {eid[:16]}...")
    print()
    print("Artifacts:")
    for name in sorted(artifact_files):
        print(f"  - {name} ({len(artifact_files[name])} bytes)")
    print()
    print("Assurance verdicts:")
    for v in capsule.assurance_verdicts:
        print(f"  - {v.dimension}: {v.status}")
    return EXIT_OK


def cmd_witness_register(args) -> int:
    """Register a witness identity and print its witness_id."""
    from iaaf.witness.attestation import build_identity

    capabilities = [c.strip() for c in args.capabilities.split(",") if c.strip()]
    limitations = [l.strip() for l in args.limitations.split(",") if l.strip()]
    trust_roots = [t.strip() for t in args.trust_roots.split(",") if t.strip()]

    identity = build_identity(
        witness_type=args.witness_type,
        trust_domain=args.trust_domain,
        public_key_b64=args.public_key,
        trust_roots=trust_roots,
        capabilities=capabilities,
        limitations=limitations,
    )

    print(json.dumps(identity.to_dict(), indent=2, sort_keys=True))
    print(f"\nWitness ID: {identity.witness_id}", file=sys.stderr)
    return EXIT_OK


def cmd_witness_attest(args) -> int:
    """Build and sign a witness attestation (no observations recorded yet)."""
    from datetime import datetime, timezone

    import base64

    from iaaf.witness.attestation import build_identity, sign_attestation
    from iaaf.witness.models import WitnessAttestation

    # Decode private seed
    private_seed_raw = args.private_seed.strip()
    if len(private_seed_raw) == 44:
        private_seed = base64.b64decode(private_seed_raw)
    else:
        private_seed = bytes.fromhex(private_seed_raw)

    # Build a minimal identity for signing
    identity = build_identity(
        witness_type="host_os",
        trust_domain="iaaf-default",
        public_key_b64="",  # filled from verifier side
        capabilities=[],
        limitations=[],
        registered_at=datetime.now(timezone.utc).isoformat(),
    )
    identity.witness_id = args.witness_id

    attestation = WitnessAttestation(
        experiment_id=args.experiment_id,
        witness_id=args.witness_id,
        observations=[],
        observation_completeness=args.completeness,
        tamper_evidence="",
        isolated_from_experimenter=args.isolated,
        trust_domain="iaaf-default",
        issued_at=datetime.now(timezone.utc).isoformat(),
    )

    sign_attestation(attestation, private_seed, args.key_id)

    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(attestation.to_dict(), indent=2, sort_keys=True))

    print(f"Witness attestation: {out_path}")
    print(f"  Experiment:  {attestation.experiment_id}")
    print(f"  Witness:     {attestation.witness_id}")
    print(f"  Key ID:      {attestation.key_id}")
    print(f"  Isolated:    {attestation.isolated_from_experimenter}")
    print(f"  Completeness: {attestation.observation_completeness}")
    return EXIT_OK


def cmd_witness_verify(args) -> int:
    """Verify a witness attestation signature against a public key."""
    import base64

    from iaaf.witness.attestation import verify_attestation
    from iaaf.witness.models import WitnessAttestation

    att_path = Path(args.attestation)
    if not att_path.exists():
        print(f"error: attestation not found: {att_path}", file=sys.stderr)
        return 1

    try:
        att_dict = json.loads(att_path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError) as e:
        print(f"error: invalid attestation JSON: {e}", file=sys.stderr)
        return 1

    att = WitnessAttestation(
        schema=att_dict.get("schema", "iaaf.witness_attestation.v1"),
        experiment_id=att_dict.get("experiment_id", ""),
        witness_id=att_dict.get("witness_id", ""),
        observations=att_dict.get("observations", []),
        observation_completeness=att_dict.get("observation_completeness", 1.0),
        tamper_evidence=att_dict.get("tamper_evidence", ""),
        isolated_from_experimenter=att_dict.get("isolated_from_experimenter", False),
        trust_domain=att_dict.get("trust_domain", ""),
        issued_at=att_dict.get("issued_at", ""),
        signature=att_dict.get("signature", ""),
        key_id=att_dict.get("key_id", ""),
    )

    public_key_raw = args.public_key.strip()
    if len(public_key_raw) == 44:
        public_key = base64.b64decode(public_key_raw)
    else:
        public_key = bytes.fromhex(public_key_raw)

    ok = verify_attestation(att, public_key)
    print(f"Witness attestation signature: {'VALID' if ok else 'INVALID'}")
    print(f"  Experiment:  {att.experiment_id}")
    print(f"  Witness:     {att.witness_id}")
    print(f"  Key ID:      {att.key_id}")
    print(f"  Isolated:    {att.isolated_from_experimenter}")
    return EXIT_OK if ok else 1


def cmd_replication_run(args) -> int:
    """Run cross-backend replication of a candidate experiment."""
    import hashlib

    from iaaf.replication.engine import ReplicationEngine
    from iaaf.replication.models import (
        BackendType,
    )

    # Load candidate code
    if args.candidate_file:
        candidate_code = Path(args.candidate_file).read_text(encoding="utf-8")
    else:
        candidate_code = args.candidate

    backends = [b.strip() for b in args.backends.split(",") if b.strip()]
    for b in backends:
        if b not in (BackendType.HOST_SUBPROCESS,
                     BackendType.WINDOWS_SANDBOX,
                     BackendType.DOCKER_CONTAINER):
            print(f"error: unknown backend type: {b}", file=sys.stderr)
            return 1

    engine = ReplicationEngine(timeout_s=300,
                               tolerance=args.tolerance)
    record = engine.run(
        candidate_code=candidate_code,
        experiment_id=args.experiment_id,
        original_capsule_id=args.original_capsule_id,
        backends=backends,
        created_by="iaaf-cli",
    )

    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(record.to_dict(), indent=2, sort_keys=True))

    print(f"Replication record: {out_path}")
    print(f"  Replication ID:  {record.replication_id}")
    print(f"  Experiment:      {record.experiment_id}")
    print(f"  Overall:         {record.overall_agreement}")
    print(f"  Backends:        {len(record.backends)}")
    for b in record.backends:
        print(f"    {b.backend_type}: metric={b.metric_value}, "
              f"status={b.terminal_status}")
    return EXIT_OK


def cmd_replication_verify(args) -> int:
    """Verify a replication record structure."""
    rec_path = Path(args.replication_record)
    if not rec_path.exists():
        print(f"error: replication record not found: {rec_path}", file=sys.stderr)
        return 1

    try:
        rec = json.loads(rec_path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError) as e:
        print(f"error: invalid replication record JSON: {e}", file=sys.stderr)
        return 1

    if rec.get("schema") != "iaaf.replication.v1":
        print(f"error: not a replication record (schema={rec.get('schema')!r})",
              file=sys.stderr)
        return 1

    required = ("replication_id", "experiment_id", "created_at", "created_by",
                "backends", "agreement_matrix", "overall_agreement")
    missing = [f for f in required if f not in rec]
    if missing:
        print(f"error: missing fields: {', '.join(missing)}", file=sys.stderr)
        return 1

    if rec["overall_agreement"] not in ("agree", "disagree", "inconclusive"):
        print(f"error: invalid overall_agreement: {rec['overall_agreement']!r}",
              file=sys.stderr)
        return 1

    print(f"Replication record: VALID")
    print(f"  Replication ID:  {rec['replication_id']}")
    print(f"  Experiment:      {rec['experiment_id']}")
    print(f"  Overall:         {rec['overall_agreement']}")
    print(f"  Backends:        {len(rec['backends'])}")
    return EXIT_OK


def cmd_promotion_create(args) -> int:
    """Create a pending promotion record for a verified capsule."""
    from iaaf.promotion.engine import PromotionEngine

    engine = PromotionEngine(
        promotion_dir=Path(args.repo) / ".iaaf" / "promotion",
    )
    rec = engine.create_pending(
        capsule_id=args.capsule_id,
        experiment_id=args.experiment_id,
        created_by=args.created_by,
    )
    print(f"Promotion record created: {rec.promotion_id}")
    print(f"  Capsule:      {rec.capsule_id}")
    print(f"  Experiment:   {rec.experiment_id}")
    print(f"  Decision:     {rec.decision}")
    print(f"  Created at:   {rec.created_at}")
    print(f"  Created by:   {rec.created_by}")
    return EXIT_OK


def cmd_promotion_approve(args) -> int:
    """Approve a pending promotion (requires owner token)."""
    from iaaf.promotion.engine import PromotionEngine

    engine = PromotionEngine(
        promotion_dir=Path(args.repo) / ".iaaf" / "promotion",
        owner_token=args.owner_token,
    )
    rec = engine.approve(
        promotion_id=args.promotion_id,
        owner_token=args.owner_token,
        reason=args.reason,
        reviewed_by=args.reviewed_by,
    )
    if rec is None:
        print(f"error: could not approve promotion {args.promotion_id} "
              f"(not found, already decided, or invalid owner token)",
              file=sys.stderr)
        return 1
    print(f"Promotion approved: {rec.promotion_id}")
    print(f"  Decision:   {rec.decision}")
    print(f"  Reviewed at: {rec.reviewed_at}")
    print(f"  Reviewed by: {rec.reviewed_by}")
    return EXIT_OK


def cmd_promotion_reject(args) -> int:
    """Reject a pending promotion (requires owner token)."""
    from iaaf.promotion.engine import PromotionEngine

    engine = PromotionEngine(
        promotion_dir=Path(args.repo) / ".iaaf" / "promotion",
        owner_token=args.owner_token,
    )
    rec = engine.reject(
        promotion_id=args.promotion_id,
        owner_token=args.owner_token,
        reason=args.reason,
        reviewed_by=args.reviewed_by,
    )
    if rec is None:
        print(f"error: could not reject promotion {args.promotion_id} "
              f"(not found, already decided, or invalid owner token)",
              file=sys.stderr)
        return 1
    print(f"Promotion rejected: {rec.promotion_id}")
    print(f"  Decision:   {rec.decision}")
    print(f"  Reviewed at: {rec.reviewed_at}")
    print(f"  Reviewed by: {rec.reviewed_by}")
    return EXIT_OK


def cmd_promotion_list(args) -> int:
    """List promotion records."""
    from iaaf.promotion.engine import PromotionEngine

    engine = PromotionEngine(
        promotion_dir=Path(args.repo) / ".iaaf" / "promotion",
    )
    records = engine.list_pending() if args.pending else engine.list_all()
    if not records:
        print("No promotion records.")
        return EXIT_OK
    for rec in records:
        print(f"{rec.promotion_id:16s} {rec.decision:12s} "
              f"capsule={rec.capsule_id} exp={rec.experiment_id} "
              f"reviewed={rec.reviewed_by or '-'}")
    return EXIT_OK


def cmd_promotion_budget(args) -> int:
    """Show budget snapshot from a live ledger."""
    from iaaf.policy.budget import BudgetLedger
    from iaaf.promotion.engine import PromotionEngine

    engine = PromotionEngine(
        promotion_dir=Path(args.repo) / ".iaaf" / "promotion",
    )
    ledger = BudgetLedger()
    snap = engine.budget_snapshot(ledger)
    print(json.dumps(snap.to_dict(), indent=2))
    return EXIT_OK


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="iaaf",
        description="IAAF: Proof-Carrying Autonomous Experimentation",
        epilog=CAPSULE_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter)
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

    # ---- Capsule subcommands ----
    cap = sub.add_parser("capsule", help="Evidence Capsule operations")
    cap_sub = cap.add_subparsers(dest="capsule_cmd", required=True)

    cap_create = cap_sub.add_parser("create", help="create an Evidence Capsule")
    cap_create.add_argument("experiment", help="experiment directory (must contain experiment.json)")
    cap_create.add_argument("--output", "-o", default="experiment.iaaf",
                            help="output capsule path (default: experiment.iaaf)")
    cap_create.add_argument("--seed", help="hex Ed25519 seed for signing (demo only)")
    cap_create.add_argument("--key-id", default="demo-key-001",
                            help="signer key identifier (default: demo-key-001)")
    cap_create.set_defaults(func=cmd_capsule_create)

    cap_seal = cap_sub.add_parser("seal", help="seal an Evidence Capsule (immutable after sealing)")
    cap_seal.add_argument("experiment", help="experiment directory (must contain experiment.json)")
    cap_seal.add_argument("--output", "-o", default="experiment.iaaf",
                          help="output capsule path (default: experiment.iaaf)")
    cap_seal.add_argument("--seed", help="hex Ed25519 seed for signing (demo only)")
    cap_seal.add_argument("--key-id", default="demo-key-001",
                          help="signer key identifier (default: demo-key-001)")
    cap_seal.set_defaults(func=cmd_capsule_seal)

    cap_verify = cap_sub.add_parser("verify", help="verify a capsule offline")
    cap_verify.add_argument("capsule", help="path to .iaaf capsule file")
    cap_verify.add_argument("--trust-policy", "-p", required=True,
                            help="path to trust policy JSON file")
    cap_verify.add_argument("--format", "-f", choices=["text", "json"], default="text",
                            help="output format (default: text)")
    cap_verify.add_argument("--witness-key", default=None,
                            help="witness Ed25519 public key (base64 or hex) to verify witness attestations")
    cap_verify.set_defaults(func=cmd_capsule_verify)

    cap_inspect = cap_sub.add_parser("inspect", help="inspect capsule contents")
    cap_inspect.add_argument("capsule", help="path to .iaaf capsule file")
    cap_inspect.set_defaults(func=cmd_capsule_inspect)

    # ---- Witness subcommands ----
    wit = sub.add_parser("witness", help="Independent Execution Witness operations")
    wit_sub = wit.add_subparsers(dest="witness_cmd", required=True)

    wit_register = wit_sub.add_parser("register", help="register a witness identity")
    wit_register.add_argument("witness_type", choices=["host_os", "hypervisor", "network_proxy", "external_attestation_service"])
    wit_register.add_argument("trust_domain", help="trust domain this witness belongs to")
    wit_register.add_argument("--public-key", required=True, help="Ed25519 public key (base64 or hex)")
    wit_register.add_argument("--trust-roots", default="", help="comma-separated key IDs that vouch for this witness")
    wit_register.add_argument("--capabilities", default="process_lifecycle,file_access,network_activity,resource_limits,artifact_production", help="comma-separated capabilities")
    wit_register.add_argument("--limitations", default="", help="comma-separated limitations")
    wit_register.set_defaults(func=cmd_witness_register)

    wit_attest = wit_sub.add_parser("attest", help="build and sign a witness attestation")
    wit_attest.add_argument("experiment_id", help="experiment identity this attestation is bound to")
    wit_attest.add_argument("witness_id", help="identity of the witness")
    wit_attest.add_argument("--private-seed", required=True, help="Ed25519 private seed (hex or base64)")
    wit_attest.add_argument("--key-id", default="witness-key-001", help="signer key identifier")
    wit_attest.add_argument("--isolated", action="store_true", help="witness is outside the experimenter's control boundary")
    wit_attest.add_argument("--completeness", type=float, default=1.0, help="observation completeness 0.0-1.0")
    wit_attest.add_argument("--output", "-o", default="witness_attestation.json", help="output attestation path")
    wit_attest.set_defaults(func=cmd_witness_attest)

    wit_verify = wit_sub.add_parser("verify", help="verify a witness attestation signature")
    wit_verify.add_argument("attestation", help="path to witness attestation JSON")
    wit_verify.add_argument("--public-key", required=True, help="witness Ed25519 public key (base64 or hex)")
    wit_verify.set_defaults(func=cmd_witness_verify)

    # ---- Replication subcommands ----
    rep = sub.add_parser("replication", help="Cross-backend replication engine")
    rep_sub = rep.add_subparsers(dest="replication_cmd", required=True)

    rep_run = rep_sub.add_parser("run", help="run cross-backend replication of a candidate")
    rep_run.add_argument("experiment_id", help="experiment identity this replication is bound to")
    rep_run.add_argument("--candidate", required=True, help="Python source to execute (must print 'metric: <value>')")
    rep_run.add_argument("--candidate-file", default=None, help="path to Python source file (alternative to --candidate)")
    rep_run.add_argument("--original-capsule-id", default=None, help="source capsule ID this replication is linked to")
    rep_run.add_argument("--backends", default="host_subprocess", help="comma-separated backend types (host_subprocess,windows_sandbox,docker_container)")
    rep_run.add_argument("--tolerance", type=float, default=1e-9, help="metric agreement tolerance")
    rep_run.add_argument("--output", "-o", default="replication_record.json", help="output replication record path")
    rep_run.set_defaults(func=cmd_replication_run)

    rep_verify = rep_sub.add_parser("verify", help="verify a replication record structure")
    rep_verify.add_argument("replication_record", help="path to replication record JSON")
    rep_verify.set_defaults(func=cmd_replication_verify)

    # ---- Promotion subcommands ----
    prom = sub.add_parser("promotion", help="Research & Promotion Engine operations")
    prom_sub = prom.add_subparsers(dest="promotion_cmd", required=True)

    prom_create = prom_sub.add_parser("create", help="create a pending promotion record for a capsule")
    prom_create.add_argument("capsule_id", help="capsule identity to promote")
    prom_create.add_argument("experiment_id", help="experiment identity this promotion is bound to")
    prom_create.add_argument("--repo", default=".", help="repository root (default: current directory)")
    prom_create.add_argument("--created-by", default="operator", help="identity creating the promotion record")
    prom_create.set_defaults(func=cmd_promotion_create)

    prom_approve = prom_sub.add_parser("approve", help="approve a pending promotion (requires owner token)")
    prom_approve.add_argument("promotion_id", help="promotion record ID")
    prom_approve.add_argument("--owner-token", required=True, help="owner token for authorization")
    prom_approve.add_argument("--repo", default=".", help="repository root (default: current directory)")
    prom_approve.add_argument("--reason", default="", help="approval reason")
    prom_approve.add_argument("--reviewed-by", default="operator", help="identity reviewing")
    prom_approve.set_defaults(func=cmd_promotion_approve)

    prom_reject = prom_sub.add_parser("reject", help="reject a pending promotion (requires owner token)")
    prom_reject.add_argument("promotion_id", help="promotion record ID")
    prom_reject.add_argument("--owner-token", required=True, help="owner token for authorization")
    prom_reject.add_argument("--repo", default=".", help="repository root (default: current directory)")
    prom_reject.add_argument("--reason", default="", help="rejection reason")
    prom_reject.add_argument("--reviewed-by", default="operator", help="identity reviewing")
    prom_reject.set_defaults(func=cmd_promotion_reject)

    prom_list = prom_sub.add_parser("list", help="list promotion records")
    prom_list.add_argument("--pending", action="store_true", help="show only pending promotions")
    prom_list.add_argument("--repo", default=".", help="repository root (default: current directory)")
    prom_list.set_defaults(func=cmd_promotion_list)

    prom_budget = prom_sub.add_parser("budget", help="show budget snapshot")
    prom_budget.add_argument("--repo", default=".", help="repository root (default: current directory)")
    prom_budget.set_defaults(func=cmd_promotion_budget)

    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())