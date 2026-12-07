# IAAF Protocol Specification — Claim-Bound Evidence Verification

**Status:** Specification draft (Phase 3.11.15) — no production code modified, no commits.
**Source repository:** `D:\IAAF`, Git HEAD `cbc7df02b8eab28f59a03005bf18cdeb15b40eb8`, branch `master`.
**Strategic direction:** Proof-Carrying Autonomous Experimentation.

---

## 0. Purpose and Scope

IAAF is an independent verification infrastructure for autonomous experiments. It does **not** generate hypotheses, execute agents, or compete as a research agent. It accepts work from autonomous agents (Codex, Claude, Kimi, local models, custom agents, research systems) and independently establishes what that work proves.

The protocol's core concept is **claim-bound evidence verification**: every experiment makes claims, every claim requires evidence, every piece of evidence has provenance, and every conclusion is limited to what that evidence actually establishes. IAAF never issues a bare `PASS` — it reports exactly which claims were verified, which remain uncertain, and why.

Three architectural rules are frozen:

1. **The agent is never its own authority.** An agent may propose, execute, and report. It cannot independently certify its own success.
2. **Evidence must be independently verifiable.** A third party must be able to inspect an Evidence Capsule offline without trusting the original AI, orchestrator, or user interface.
3. **Assurance is claim-specific.** IAAF never reduces limited, successful tests into broad security or correctness guarantees.

---

## 1. Fundamental Objects

All objects are versioned, machine-readable, content-addressed where applicable, and bound to a stable experiment identity across execution, evidence collection, verification, and replication.

### 1.1 Identifiers and content addressing

| Identifier | Format | Purpose |
|---|---|---|
| `experiment_id` | `uuid4` hex, lowercase | Stable identity for one experiment across its lifecycle |
| `claim_id` | `uuid4` hex, lowercase | Stable identity for one claim within an experiment |
| `evidence_id` | `sha256` hex of canonical evidence bytes | Content address for evidence items |
| `capsule_id` | `uuid4` hex, lowercase | Identity of one Evidence Capsule |
| `witness_id` | `sha256` hex of witness public key + trust domain | Identity of a witness |
| `evaluator_id` | `sha256` hex of evaluator bundle manifest | Identity of an evaluator instance |
| `schema_version` | `MAJOR.MINOR` (e.g. `1.0`) | Protocol schema version |

**Content hash:** SHA-256 over canonical JSON (RFC 8785-style: sorted keys, no whitespace unless significant, UTF-8). The `sha256` field in every object covers that object's canonical bytes, enabling stale-evidence detection and replay prevention.

**Timestamp:** ISO-8601 UTC, `YYYY-MM-DDTHH:MM:SS.sssZ`. All objects carry `issued_at`; capsules carry `sealed_at`.

**Experiment lifecycle:** `registered → executing → evidenced → sealed → verified → [replicated]`. Once sealed, a capsule is immutable. Replication creates new evidence linked to the original claim; it never overwrites the original record.

### 1.2 Object catalog

| Object | Schema file | Binding | Content-addressed |
|---|---|---|---|
| Experiment Charter | `IAAF_PROTOCOL_SPEC.md` §1.3 | experiment_id | No (signed by charter issuer) |
| Authorization Grant | `IAAF_PROTOCOL_SPEC.md` §1.4 | experiment_id | Yes (grant hash) |
| Hypothesis Registration | `IAAF_PROTOCOL_SPEC.md` §1.5 | experiment_id + claim_id | Yes |
| Execution Identity | `IAAF_PROTOCOL_SPEC.md` §1.6 | experiment_id | Yes (bundle hash) |
| Source Provenance | `IAAF_PROTOCOL_SPEC.md` §1.7 | experiment_id | Yes |
| Witness Attestation | `IAAF_WITNESS_SCHEMA.json` | experiment_id | Yes |
| Evaluator Attestation | `IAAF_PROTOCOL_SPEC.md` §1.8 | experiment_id | Yes |
| Observation | `IAAF_PROTOCOL_SPEC.md` §1.9 | experiment_id + claim_id | Yes |
| Artifact Manifest | `IAAF_PROTOCOL_SPEC.md` §1.10 | experiment_id | Yes |
| Claim | `IAAF_CLAIM_SCHEMA.json` | claim_id | Yes |
| Evidence Reference | `IAAF_PROTOCOL_SPEC.md` §1.11 | claim_id → evidence_id | Yes |
| Assurance Verdict | `IAAF_PROTOCOL_SPEC.md` §1.12 | claim_id | Yes |
| Replication Record | `IAAF_PROTOCOL_SPEC.md` §1.13 | experiment_id | Yes |
| Evidence Capsule | `IAAF_EVIDENCE_CAPSULE_SCHEMA.json` | capsule_id | Yes |

### 1.3 Experiment Charter

Declares what the experiment is authorized to do, its scope, budget, and decision thresholds. Issued by a human operator or delegated authority, never by the agent under test.

```
charter {
  schema: "iaaf.charter.v1"
  experiment_id: <uuid4>
  issued_by: <operator_id>
  issued_at: <ISO-8601 UTC>
  goal: <string>                    # human-readable objective
  target: <string>                  # file or component under test
  direction: "higher" | "lower"     # metric direction
  delta_min: <float>                # minimum meaningful improvement
  epsilon0: <float>                 # zero-variance fallback threshold
  rounds_cap: <int>                 # maximum experiment rounds
  eval_timeout_s: <int>             # per-evaluation timeout
  scope_globs: [ <string> ]         # allowed file globs (e.g. ["target.*"])
  heldout_access: boolean           # whether held-out data may be touched
  network_allowed: boolean          # whether outbound network is permitted
  clipboard_allowed: boolean        # whether clipboard redirection is permitted
  witness_required: boolean         # whether an independent witness must observe
  signature: <ed25519 signature>    # over canonical bytes, by issued_by
  key_id: <string>                  # identifier of issuing key
}
```

**Mandatory:** schema, experiment_id, issued_by, issued_at, goal, target, direction, delta_min, rounds_cap, witness_required, signature, key_id.

**Scope enforcement:** `scope_globs` defines the only paths the agent may modify. `heldout_access`, `network_allowed`, `clipboard_allowed` are explicit booleans — absence means denied.

### 1.4 Authorization Grant

Binds an agent to a charter with time-bounded, revocable authority.

```
grant {
  schema: "iaaf.grant.v1"
  grant_id: <uuid4>
  experiment_id: <uuid4>
  agent_id: <string>                # identity of the autonomous agent
  issued_by: <operator_id>
  issued_at: <ISO-8601 UTC>
  expires_at: <ISO-8601 UTC | null> # null = no expiry (still revocable)
  actions_allowed: [ <string> ]     # e.g. ["edit_target","run_evaluator","worktree_commit"]
  actions_owner_required: [ <string> ] # e.g. ["deps_or_manifest_change","heldout_access","delivery"]
  revocation_list_hash: <sha256>    # hash of current revocation list
  signature: <ed25519 signature>    # over canonical bytes, by issued_by
  key_id: <string>
}
```

**Verification:** grant must not be expired, must not appear in revocation list, and the action being performed must be in `actions_allowed` (or in `actions_owner_required` with a valid owner token). The agent cannot self-issue or self-extend a grant.

### 1.5 Hypothesis Registration

Pre-registers a falsifiable claim before execution. A hypothesis without a falsifier is not a scientific hypothesis under this protocol.

```
hypothesis {
  schema: "iaaf.hypothesis.v1"
  hypothesis_id: <uuid4>
  experiment_id: <uuid4>
  claim_id: <uuid4>                 # links to the claim this hypothesis tests
  statement: <string>
  predicted_direction: "higher" | "lower"
  predicted_delta: <float>
  falsifier: <string>               # condition under which the hypothesis is rejected
  minimal_test: <string>            # smallest experiment that could falsify it
  supporting_evidence_ids: [ <evidence_id> ] # literature or prior-evidence references
  nearest_prior_work: <string>      # closest known related work
  registered_at: <ISO-8601 UTC>
  signature: <ed25519 signature>    # over canonical bytes, by registering authority
  key_id: <string>
}
```

**Falsifier requirement:** `falsifier` is mandatory. A hypothesis that cannot state what would reject it is rejected at registration.

### 1.6 Execution Identity

Describes the runtime environment in which the experiment executes, bound to the evaluator bundle manifest.

```
execution_identity {
  schema: "iaaf.execution.v1"
  experiment_id: <uuid4>
  evaluator_id: <sha256>            # hash of evaluator bundle manifest
  runtime: <string>                 # e.g. "3.11.9 (CPython)"
  cwd: <string>                     # working directory at execution
  files: { <path>: <sha256> }       # entry + transitively imported local modules
  env_allowlist: { <var>: <value> } # permitted environment variables
  external: { <name>: <sha256> }    # snapshotted external resources
  native_libs: [ <string> ]         # native libraries (best-effort)
  sandbox_backend: "windows_sandbox" | "docker" | "host_subprocess" | <string>
  sandbox_config_hash: <sha256>     # hash of the sandbox configuration (WSB/Dockerfile)
  issued_at: <ISO-8601 UTC>
}
```

**Fail-closed:** uncaptured dynamic dependencies cause registration to fail. The execution identity establishes *what ran*, not *that it ran correctly*.

### 1.7 Source Provenance

Records the exact source revision and content hashes of everything the experiment touches.

```
source_provenance {
  schema: "iaaf.source.v1"
  experiment_id: <uuid4>
  base_commit: <sha256>             # git commit the experiment started from
  experiment_commit: <sha256>       # git commit after the agent's modification
  diff_hash: <sha256>               # hash of the committed diff
  modified_files: [ <path> ]        # files changed by the agent
  protected_files_untouched: boolean # whether scope_globs were respected
  target_content_hash: <sha256>     # hash of the target file after modification
  evaluator_content_hash: <sha256>  # hash of the evaluator (must match charter baseline)
  recorded_at: <ISO-8601 UTC>
}
```

**Key invariant:** `evaluator_content_hash` must equal the baseline hash from the charter. Any change to the evaluator invalidates the experiment (fail-closed, like IAAF's existing `evaluator_modified` halt).

### 1.8 Evaluator Attestation

The independent evaluator's signed statement of what it measured.

```
evaluator_attestation {
  schema: "iaaf.evaluator.v1"
  experiment_id: <uuid4>
  evaluator_id: <sha256>
  metric_name: <string>
  metric_value: <float | null>
  metric_domain: [ <float>, <float> ] | null
  domain_valid: boolean
  finite: boolean
  non_saturated: boolean
  seeds: [ <int> ]                  # random seeds used
  seed_results: [ <float> ]         # per-seed results
  gain_directional: <float>         # G = d * (cand_mean - base_mean)
  statistical_floor: <float>        # max(sigma_base, delta_min) or epsilon0
  accepted: boolean                 # whether gain passes the floor
  nonce: <string>                   # fresh nonce from orchestrator, echoed by evaluator
  timestamp_utc: <ISO-8601 UTC>
  signature: <ed25519 signature>    # over canonical bytes, by evaluator key
  key_id: <string>
}
```

**Nonce binding:** The orchestrator issues a fresh nonce per evaluation; the evaluator echoes it. This blocks forged or replayed metrics.

### 1.9 Observation

A single recorded observation of system behavior, linked to a claim.

```
observation {
  schema: "iaaf.observation.v1"
  observation_id: <uuid4>
  experiment_id: <uuid4>
  claim_id: <uuid4>
  observation_type: "file_access" | "network" | "process" | "resource" | "artifact" | "clipboard"
  actor: "guest" | "host" | "witness" | "evaluator"
  path: <string | null>             # file path accessed, if applicable
  operation: <string | null>        # read | write | execute | connect | ...
  result: <string | null>           # allowed | denied | error
  details: { <string>: <any> }      # instrument-specific structured data
  timestamp_utc: <ISO-8601 UTC>
  source: "guest_telemetry" | "host_observed" | "witness_observed" | "external_attestation"
  hash_chain_link: <sha256 | null>  # hash of previous observation in this claim's chain
}
```

**Observation provenance:** `source` distinguishes self-reported guest telemetry (weakest) from host-observed telemetry, witness-observed evidence, and external trust-domain attestations (strongest). The `hash_chain_link` creates a tamper-evident chain per claim.

### 1.10 Artifact Manifest

Content-addressed manifest of all experiment artifacts.

```
artifact_manifest {
  schema: "iaaf.artifact.v1"
  experiment_id: <uuid4>
  artifacts: {
    <filename>: {
      sha256: <string>,
      size_bytes: <int>,
      mime_type: <string | null>,
      role: "experiment_artifact" | "diagnostic_sidecar" | "protocol_control" | "completion_record"
    }
  }
  declared_outputs: [ <filename> ]  # outputs the experiment claimed it would produce
  missing_declared_outputs: [ <filename> ]
  unexpected_outputs: [ <filename> ] # outputs not in declared set
  sealed_at: <ISO-8601 UTC>
}
```

**Role separation:** `diagnostic_sidecar` (stdout/stderr/error), `protocol_control` (completion.json), and `experiment_artifact` are kept distinct. Unexpected outputs fail verification.

### 1.11 Evidence Reference

Links a claim to the evidence supporting or refuting it.

```
evidence_reference {
  schema: "iaaf.evidence.v1"
  claim_id: <uuid4>
  evidence_id: <sha256>             # content hash of the evidence object
  evidence_type: "execution_identity" | "source_provenance" | "witness_attestation" |
                 "evaluator_attestation" | "observation" | "artifact_manifest" |
                 "replication_record"
  supports: boolean                 # true = supports claim, false = refutes claim
  sufficiency: "sufficient" | "partial" | "insufficient"
  recorded_at: <ISO-8601 UTC>
}
```

### 1.12 Assurance Verdict

The per-claim determination of assurance level.

```
assurance_verdict {
  schema: "iaaf.assurance.v1"
  claim_id: <uuid4>
  dimension: <string>               # e.g. "artifact_integrity", "execution_identity", "isolation"
  status: "VERIFIED" | "INFERRED" | "UNKNOWN" | "BLOCKED" | "CONTRADICTED"
  evidence_references: [ <evidence_id> ] # evidence supporting this verdict
  verification_procedure: <string>  # how the verdict was reached
  limitations: [ <string> ]         # explicit limitations of this verdict
  trusted_keys: [ <key_id> ]        # keys trusted for this verdict
  determined_at: <ISO-8601 UTC>
  determined_by: <verifier_id>
}
```

**Status semantics:**
- `VERIFIED`: direct cryptographic or observational evidence supports the claim.
- `INFERRED`: claim follows from verified evidence via a defined procedure, but with residual uncertainty.
- `UNKNOWN`: no evidence available; claim neither supported nor refuted.
- `BLOCKED`: verification was attempted but could not complete (e.g., witness unavailable).
- `CONTRADICTED`: evidence directly refutes the claim.

A verdict is never stronger than its weakest supporting evidence.

### 1.13 Replication Record

Records an independent attempt to reproduce a claim in a different environment.

```
replication_record {
  schema: "iaaf.replication.v1"
  replication_id: <uuid4>
  original_experiment_id: <uuid4>
  replicating_environment: <string> # e.g. "ubuntu-22.04-docker", "windows-sandbox"
  evaluator_id: <sha256>            # evaluator used in replication
  metric_value: <float | null>
  gain_directional: <float | null>
  accepted: boolean | null
  agreement: "agrees" | "disagrees" | "inconclusive"
  environment_diff: { <string>: <string> } # relevant environment differences
  nondeterministic: boolean         # whether results varied across replication runs
  recorded_at: <ISO-8601 UTC>
  signature: <ed25519 signature>    # by replicating authority
  key_id: <string>
}
```

**Replication never overwrites:** a new `replication_record` is created and linked to the original `experiment_id`; the original record is unchanged.

---

## 2. Claim-Bound Evidence Verification

### 2.1 Claim structure

Every claim declares its proposition, scope, required evidence, and falsification conditions.

```
claim {
  schema: "iaaf.claim.v1"
  claim_id: <uuid4>
  experiment_id: <uuid4>
  proposition: <string>             # human-readable assertion
  scope: <string>                   # operating conditions and boundaries
  required_evidence_types: [ <evidence_type> ]
  required_assurance_levels: { <dimension>: <status> } # minimum acceptable status per dimension
  verification_procedure: <string>  # how the claim is verified
  falsification_conditions: [ <string> ] # conditions that would refute the claim
  known_limitations: [ <string> ]   # explicit limitations of this claim
  created_at: <ISO-8601 UTC>
  created_by: <agent_id | operator_id>
}
```

### 2.2 Evidence-to-claim relationship rules

The following relationships are **machine-verifiable invariants**. Violating any of them invalidates the claim:

| Rule | Statement | Rationale |
|---|---|---|
| R1 | Source integrity ≠ execution identity | A correct source hash does not prove the code executed as claimed. |
| R2 | Execution identity ≠ evaluator independence | Knowing what ran does not prove the evaluator was uncompromised. |
| R3 | Benchmark improvement ≠ correctness | A higher metric does not establish functional correctness. |
| R4 | Isolation test ≠ universal isolation | Passing one isolation test does not prove isolation in all conditions. |
| R5 | Valid signature ≠ trusted execution | A signature establishes integrity and signer identity only relative to a trusted key and trust policy. |
| R6 | Witness observation ≠ universal enforcement | A witness observing one run does not prove the sandbox is always enforced. |

**Verdict strength rule:** A claim's assurance verdict is never stronger than its weakest supporting evidence dimension. If any required dimension is `UNKNOWN`, `BLOCKED`, or `CONTRADICTED`, the overall claim cannot be `VERIFIED`.

### 2.3 Verification procedure

For each claim:
1. Gather all `evidence_reference`s linked to the `claim_id`.
2. For each required `evidence_type`, confirm at least one supporting reference exists with `sufficiency != "insufficient"`.
3. For each required assurance dimension in `required_assurance_levels`, confirm the corresponding `assurance_verdict` status meets or exceeds the minimum.
4. Check that no falsification condition is met by any refuting evidence (`supports == false`).
5. Compute the overall claim verdict: `VERIFIED` only if all required evidence and dimensions pass; otherwise `INFERRED`, `UNKNOWN`, `BLOCKED`, or `CONTRADICTED`.

---

## 3. Independent Witness Protocol

### 3.1 Witness identity and trust roots

A witness is a process or service that observes an experiment from outside the experimenter's control boundary.

```
witness_identity {
  schema: "iaaf.witness.v1"
  witness_id: <sha256>               # hash of witness public key + trust domain
  witness_type: "host_os" | "hypervisor" | "network_proxy" | "external_attestation_service"
  trust_domain: <string>             # e.g. "iaaf-host-os", "corporate-hypervisor"
  public_key: <ed25519 public key>
  trust_roots: [ <key_id> ]          # keys that can vouch for this witness
  capabilities: [ <string> ]         # what the witness can observe
  limitations: [ <string> ]          # what the witness cannot observe
  registered_at: <ISO-8601 UTC>
}
```

**Independence rule:** A witness is independent only if the experimenter cannot alter its observations or signing authority. If the experimenter controls the witness host, can modify witness code, or can extract witness keys, the witness is *not* independent — its verdicts are downgraded accordingly (e.g., `INFERRED` at best, never `VERIFIED` for isolation claims).

### 3.2 Observation categories

| Category | What is observed | Trusted source | Example evidence |
|---|---|---|---|
| Process lifecycle | start, exit, return code, duration | Host OS / hypervisor | process tree, exit code |
| File access | read, write, execute, create, delete | Host file-system monitor | path, operation, result |
| Network activity | connect, bind, send, receive | Network proxy / hypervisor | host, port, protocol, bytes |
| Resource limits | CPU, memory, pids, disk | Container / sandbox runtime | limit, usage, violation |
| Artifact production | file created, size, hash | Host file-system monitor | path, sha256, size |
| Clipboard | read, write, redirection state | Host clipboard monitor | operation, result |

**Source hierarchy (strongest to weakest):**
1. `external_attestation` — independently controlled trust domain (e.g., remote attestation)
2. `witness_observed` — independent witness outside experimenter boundary
3. `host_observed` — host OS observation, but experimenter may control host
4. `guest_telemetry` — self-reported from inside the sandbox (weakest, easily forged)

### 3.3 Witness attestation schema

Defined in `IAAF_WITNESS_SCHEMA.json`. Key fields:

```
witness_attestation {
  schema: "iaaf.witness_attestation.v1"
  experiment_id: <uuid4>
  witness_id: <sha256>
  observations: [ <observation> ]    # linked observations
  observation_completeness: <float>  # 0.0–1.0, fraction of expected observations captured
  tamper_evidence: <string>          # hash chain or sealed log reference
  isolated_from_experimenter: boolean # whether witness is outside experimenter control
  trust_domain: <string>
  issued_at: <ISO-8601 UTC>
  signature: <ed25519 signature>     # by witness key
  key_id: <string>
}
```

### 3.4 Witness compromise and failure

| Failure mode | Detection | Effect on verdicts |
|---|---|---|
| Witness unavailable | `witness_attestation` missing | Isolation/confidentiality claims → `BLOCKED` |
| Witness key compromised | Trust root revocation | All witness-attested claims → `INFERRED` at best |
| Observation gap | `observation_completeness` < 1.0 | Affected dimensions → `UNKNOWN` or `BLOCKED` |
| Tamper evidence broken | Hash chain mismatch | All witness evidence → `CONTRADICTED` |
| Experimenter controls witness host | `isolated_from_experimenter == false` | Witness verdicts downgraded to `INFERRED` |

### 3.5 Witness interoperability

Alternative witness implementations (host OS agent, hypervisor module, network proxy, remote attestation service) interoperate through:
- A common observation schema (section 1.9)
- A common attestation schema (`IAAF_WITNESS_SCHEMA.json`)
- Ed25519 signatures over canonical JSON
- Verifiable trust roots

A verifier trusts a witness only if its key is in the verifier's trust roots **and** the witness's `isolated_from_experimenter` is true **and** `observation_completeness` meets the claim's threshold.

---

## 4. Prior-Art Challenge

For every proposed protocol capability, the closest prior-art counterpart from the architecture review is identified. Capabilities already solved elsewhere are marked as overlap; IAAF's differentiation is in the integrated, interoperable protocol with precise verification semantics.

| IAAF capability | Closest prior-art counterpart | Overlap? | IAAF differentiation |
|---|---|---|---|
| Experiment Charter | Gyubin `research_contract.yaml`, hugoferreira `goal set`, Ardynai `research_config.yaml` | High overlap | Explicit scope booleans (heldout, network, clipboard), mandatory witness flag, signed by operator |
| Authorization Grant | svayatta grant + Cedar/Rego, jinngimk trust policy | High overlap | Time-bounded, revocable, action-scoped, bound to experiment_id |
| Hypothesis Registration (with mandatory falsifier) | Gyubin hypothesis certificate, hugoferreira hypothesis with min_effect | Medium overlap | IAAF makes falsifier mandatory; pre-registration before execution |
| Execution Identity | Gyubin protection manifest SHA-256, pi-rsi frozen evaluator | Medium overlap | AST import tracing, env allowlist, sandbox config hash, nonce binding |
| Source Provenance | Gyubin protection manifest, pi-rsi starter/eval separation | Medium overlap | evaluator_content_hash must equal baseline (fail-closed on evaluator modification) |
| Evaluator Attestation (with nonce) | Gyubin evaluator, pi-rsi frozen evaluator | Medium overlap | Nonce echo prevents forged metrics; per-seed results |
| Observation (file, network, process) | Gyubin ContainerSandbox observations, pi-rsi PROXY.md | Medium overlap | Source hierarchy (guest_telemetry < host_observed < witness_observed < external_attestation) |
| Witness protocol | svayatta gateway (tool authorization), jinngimk witness/replay | Low overlap for *experiment execution* witnessing | svayatta witnesses tool calls; IAAF witnesses experiment execution lifecycle |
| Artifact Manifest with role separation | jinngimk canonical EvidenceEnvelope | Medium overlap | Explicit role separation: experiment_artifact vs diagnostic_sidecar vs protocol_control |
| Claim structure with evidence types | jinngimk canonical TestCase/attestation | Medium overlap | Machine-verifiable invariants R1–R6; verdict-strength rule |
| Assurance verdicts (VERIFIED/INFERRED/UNKNOWN/BLOCKED/CONTRADICTED) | jinngimk UNVERIFIED/ELIGIBLE/PASS distinction, Gyubin D2-A disclosures | Medium overlap | IAAF's 5-level taxonomy with explicit limitations per dimension |
| Evidence Capsule (signed, portable, offline-verifiable) | svayatta Merkle transparency log, agenttrial Ed25519 receipt + EAS anchor | Medium overlap | Unified capsule binding all experiment evidence types + claim graph |
| Replication Record | pi-rsi PROXY.md (dev/forecast/official agreement), Gyubin multi-seed reproduction | Medium overlap | Cross-backend replication creating new linked evidence, never overwriting |
| Claim-and-evidence graph | Gyubin ledger + hyp/* branches, pi-rsi research Wiki layers | High overlap | Explicit graph linking hypothesis→intervention→execution→observation→artifact→evaluator→conclusion→contradiction |

**Already solved elsewhere (do not claim as unique):**
- Content-addressed evidence (jinngimk, svayatta, agenttrial)
- Sandbox isolation (Gyubin Docker, pi-rsi frozen evaluator, jinngimk sandbox verify)
- Signed receipts (svayatta, agenttrial)
- Offline verification (svayatta offline verifier, agenttrial browser verifier)
- Multi-seed statistics (Gyubin paired bootstrap)
- Blind/adversarial review (Gyubin codex reviewer, agenttrial adversarial trials)

**IAAF's genuine differentiation claim:** The *integration* of all evidence types into a single portable, content-addressed, offline-verifiable Evidence Capsule with claim-specific assurance verdicts and machine-verifiable evidence-to-claim invariants (R1–R6), witnessed by an independent execution observer outside the experimenter's control boundary. No single prior art unifies all of these with IAAF's evidence-level taxonomy.

---

## 5. Trust and Threat-Model Limitations

The following limitations are explicit and must appear in every Evidence Capsule's disclaimer:

1. **Local signature ≠ independent trust.** A host-generated Ed25519 signature proves the signer saw the data and possessed the key. It does *not* prove execution was isolated, uncompromised, or trustworthy.
2. **Artifact integrity ≠ confidentiality ≠ isolation.** Verifying that a file's hash matches does not prove it was kept secret or that the sandbox prevented all access.
3. **Finite test bounds.** Passing isolation tests for specific paths/configurations does not prove universal isolation. `isolation` assurance is always scoped to tested conditions.
4. **Witness compromise.** If the experimenter controls the witness host or keys, witness verdicts are downgraded to `INFERRED` at best.
5. **No global security score.** IAAF never reduces multidimensional assurance to one score. A `PASS`-like summary is not issued.
6. **Replication does not overwrite.** Replication creates new linked evidence; contradictory results are preserved, not hidden.
