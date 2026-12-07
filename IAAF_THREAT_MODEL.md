# IAAF Threat Model

**Status:** Specification draft (Phase 3.11.15) — no production code modified, no commits.
**Source repository:** `D:\IAAF`, Git HEAD `cbc7df02b8eab28f59a03005bf18cdeb15b40eb8`, branch `master`.

---

## 1. Purpose

This threat model identifies threats to IAAF's claim-bound evidence verification system and documents the mitigations, residual risks, and explicit limitations. It implements Rules 1–3: the agent is never its own authority; evidence is independently verifiable; assurance is claim-specific.

---

## 2. Threat Actors

| Actor | Capabilities | Motivation |
|---|---|---|
| **Autonomous agent (under test)** | Proposes hypotheses, modifies target code, runs evaluations, reports results. Cannot sign capsules or grants. | Appear successful; hide failures; inflate metrics. |
| **Compromised orchestrator** | Controls event logging, checkpointing, grant issuance. Can suppress or alter events. | Cover up agent failures; forge acceptance. |
| **Compromised evaluator** | Controls metric computation and reporting. | Report false improvements; hide regressions. |
| **Compromised witness** | Controls observation logging and signing. Can omit or alter observations. | Hide isolation violations; fabricate clean records. |
| **External attacker** | Network access to IAAF infrastructure (if exposed). | Tamper with evidence; replay old results. |
| **Experimenter / operator** | Issues charters and grants; holds owner token; can clear stop files. | Override safety controls; approve invalid experiments. |
| **Insider with key access** | Holds signing keys for charter, grant, evaluator, witness, or capsule. | Forge evidence; sign invalid capsules. |

---

## 3. Threats and Mitigations

### 3.1 Agent self-certification

**Threat:** The agent claims its own success without independent verification.

**Mitigation:** Rule 1 — the agent cannot sign capsules, grants, or evaluator attestations. The Evidence Capsule is sealed by an independent verifier (`sealed_by`), not the agent. The agent's report is treated as `guest_telemetry` (weakest evidence source) unless corroborated by witness or evaluator attestations.

**Residual risk:** None for capsule-level trust; the agent cannot forge the capsule signature.

### 3.2 Evaluator tampering

**Threat:** The agent or orchestrator modifies the evaluator to report inflated metrics.

**Mitigation:** `evaluator_content_hash` in Source Provenance must equal the charter baseline hash (fail-closed, matching IAAF's existing `evaluator_modified` halt). The Evaluator Attestation includes a fresh nonce from the orchestrator that the evaluator must echo, blocking replayed or forged metrics.

**Residual risk:** If the evaluator host itself is compromised (not just the evaluator code), the nonce could be forwarded to a real evaluator and the response returned. Mitigation: evaluator runs in a separate, isolated environment; witness observes evaluator process.

### 3.3 Scope violation (reverted edits)

**Threat:** The agent edits a file outside `scope_globs`, then reverts it before the final diff check, so the committed diff appears clean.

**Mitigation:** The Independent Execution Witness observes file access in real time (not just final diff). Any write to a path outside `scope_globs` is recorded as an observation with `result: denied` or `allowed` (if the sandbox permitted it). If allowed, the execution_isolation dimension is downgraded.

**Residual risk:** The witness may not observe all file access paths (e.g., memory-mapped files, /proc). `observation_completeness` captures this gap; affected dimensions are marked `UNKNOWN` or `BLOCKED`.

### 3.4 Held-out data leakage

**Threat:** The agent reads held-out evaluation data to tune its modification, inflating results.

**Mitigation:** `heldout_access` is an explicit boolean in the Charter (default `false`). The witness observes file access to held-out paths. Any access is recorded; if `heldout_access == false` and access occurred, the claim is `CONTRADICTED` for confidentiality.

**Residual risk:** Covert channels (timing, cache) are not observable by file-system monitoring. Confidentiality is always scoped to tested conditions.

### 3.5 Metric forgery

**Threat:** The agent fabricates metric output (e.g., prints `metric: 999.0` without actually running).

**Mitigation:** The Evaluator Attestation includes a fresh nonce. The evaluator must echo the nonce in its signed attestation. The orchestrator checks the nonce matches. Statistical guardrails reject NaN, infinity, saturated values, and out-of-domain results.

**Residual risk:** If the evaluator itself is compromised and cooperates with the agent, the nonce is useless. Mitigation: evaluator runs independently; witness observes evaluator execution.

### 3.6 Witness compromise

**Threat:** The experimenter controls the witness host or keys, allowing the witness to fabricate clean observations.

**Mitigation:** `isolated_from_experimenter` must be `true` for witness verdicts to count as `VERIFIED`. If false, witness-attested dimensions are downgraded to `INFERRED` at best. Trust roots are verifier-pinned; keys presented by the witness bundle are never authoritative.

**Residual risk:** A sophisticated experimenter could compromise the witness host without detection. The capsule's disclaimer must state the witness type and trust domain.

### 3.7 Replay / stale evidence

**Threat:** An old, valid capsule is replayed as a new experiment's result.

**Mitigation:** Each capsule is bound to a specific `experiment_id`. The `claim_id`, `evidence_id`, and `capsule_id` are unique. The verifier checks that the capsule's `experiment_id` matches the claimed experiment and that no capsule with the same `capsule_id` has been previously accepted.

**Residual risk:** The verifier must maintain a registry of accepted capsule IDs to prevent double-use.

### 3.8 Cross-experiment substitution

**Threat:** Evidence from experiment A is attached to experiment B's claim.

**Mitigation:** Every evidence object carries an `experiment_id`. Evidence References link `claim_id` → `evidence_id`. The verifier checks that all evidence in a capsule shares the same `experiment_id` as the capsule and claims.

**Residual risk:** None if verification is implemented correctly.

### 3.9 Signature forgery

**Threat:** An attacker forges an Ed25519 signature on a capsule, grant, or attestation.

**Mitigation:** All signatures use Ed25519 over canonical JSON. Keys are identified by `key_id` and verified against trust roots. Revocation lists (`revocation_list_hash` in grants) enable key rotation.

**Residual risk:** Private key compromise. Mitigation: key rotation, short-lived grants, hardware security modules for high-value keys.

### 3.10 Capsule tampering

**Threat:** Evidence objects, verdicts, or claims are modified after sealing.

**Mitigation:** The capsule signature covers canonical bytes (excluding the signature field itself). Any modification invalidates the signature. Evidence objects are content-addressed (`evidence_id = sha256` of content), so tampering changes the ID and breaks the reference chain.

**Residual risk:** None if signature verification is implemented correctly.

### 3.11 Replication contradiction suppression

**Threat:** A replicator obtains a different result and suppresses it to preserve the original claim.

**Mitigation:** Replication Records create new linked evidence; they never overwrite the original. Contradictory observations are preserved. The assurance model records `agreement: disagrees` explicitly.

**Residual risk:** A replicator could simply not publish their record. IAAF cannot force publication; consumers must check for replication records before trusting reproducibility claims.

### 3.12 Denial of service

**Threat:** The witness or evaluator is made unavailable, blocking verification.

**Mitigation:** Dimensions depending on unavailable components are marked `BLOCKED`, not `UNKNOWN` or `VERIFIED`. The capsule's disclaimer states what could not be verified.

**Residual risk:** The experiment cannot be fully verified without the missing component. This is by design — IAAF fails closed.

---

## 4. Assurance Downgrade Matrix

| Condition | Affected dimensions | Downgrade |
|---|---|---|
| `isolated_from_experimenter == false` | execution_isolation, confidentiality, witness_trustworthiness | VERIFIED → INFERRED |
| `observation_completeness < 1.0` | execution_isolation, confidentiality, artifact_integrity | Affected dimension → UNKNOWN or BLOCKED |
| Witness key not in trust roots | witness_trustworthiness | → BLOCKED |
| `evaluator_content_hash != baseline` | evaluator_independence, measurement_validity, statistical_confidence | → CONTRADICTED |
| Nonce mismatch | measurement_validity, statistical_confidence | → BLOCKED |
| `heldout_access == false` but access observed | confidentiality | → CONTRADICTED |
| Scope violation observed | execution_isolation | → CONTRADICTED |
| Hash chain mismatch | All witness-attested dimensions | → CONTRADICTED |

---

## 5. Explicit Limitations (Capsule Disclaimer)

Every Evidence Capsule must include a disclaimer covering at minimum:

1. **Local signature ≠ independent trust.** A host-generated Ed25519 signature proves the signer possessed the key and saw the data. It does not prove execution was isolated or trustworthy.
2. **Artifact integrity ≠ confidentiality ≠ isolation.** Verifying a file's hash does not prove it was kept secret or that the sandbox prevented all access.
3. **Finite test bounds.** Passing isolation tests for specific paths/configurations does not prove universal isolation.
4. **Witness scope.** The witness observed specific conditions; results may not generalize.
5. **No global score.** IAAF does not issue a universal security or correctness score.

Example disclaimer:

> "PROVISIONAL. Artifact integrity verified. Execution isolation observed by host OS witness only (not hypervisor-attested). Confidentiality not claimed beyond tested network-disable and path-restriction conditions. No universal isolation guarantee. Reproducibility UNKNOWN (no cross-backend replication performed)."
