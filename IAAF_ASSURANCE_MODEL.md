# IAAF Assurance Model

**Status:** Specification draft (Phase 3.11.15) — no production code modified, no commits.
**Source repository:** `D:\IAAF`, Git HEAD `cbc7df02b8eab28f59a03005bf18cdeb15b40eb8`, branch `master`.

---

## 1. Purpose

IAAF's assurance model is **multidimensional and claim-specific**. It never reduces limited, successful tests into a single global security or correctness score. Each assurance dimension is evaluated independently, with explicit status, supporting evidence, verification procedure, and limitations.

This model directly implements Rule 3: **Assurance is claim-specific.**

---

## 2. Assurance Dimensions

IAAF evaluates the following dimensions for every claim. Each dimension has a defined scope, required evidence, and verification procedure.

| Dimension | Scope | Required evidence types | Verification procedure |
|---|---|---|---|
| **authorization_validity** | Was the agent authorized to perform each action? | grant, observations | Check grant not expired, not revoked, action in allowed set |
| **source_provenance** | Was the correct source used and unmodified? | source_provenance, artifact_manifest | Compare content hashes to baseline; confirm scope_globs respected |
| **execution_identity** | What runtime executed the experiment? | execution_identity, witness_attestation | Confirm evaluator bundle hash; confirm sandbox config hash |
| **execution_isolation** | Did the guest stay within mapped folders? | witness_attestation, observations | Confirm no access to protected paths; confirm read-only mappings |
| **confidentiality** | Was held-out/protected data kept secret? | witness_attestation, observations | Confirm no file access to protected directories; network disabled |
| **artifact_integrity** | Are artifact hashes correct and unmodified? | artifact_manifest, evaluator_attestation | SHA-256 verify each artifact against manifest |
| **evaluator_independence** | Was the evaluator uncompromised? | execution_identity, evaluator_attestation | Confirm evaluator hash matches baseline; nonce echo valid |
| **measurement_validity** | Are metric results finite, non-saturated, in-domain? | evaluator_attestation, observations | Guardrail checks: finite, non-saturated, domain range |
| **statistical_confidence** | Is the observed gain statistically meaningful? | evaluator_attestation | G > max(sigma_base, delta_min) or epsilon0 fallback |
| **reproducibility** | Can the result be independently reproduced? | replication_record | Cross-backend agreement; nondeterminism flag |
| **witness_trustworthiness** | Is the witness independent and complete? | witness_attestation, trust_roots | isolated_from_experimenter == true; observation_completeness; key in trust roots |

---

## 3. Assurance Statuses

Each dimension receives one of five statuses. The semantics are precise and must be documented in every verdict.

| Status | Meaning | Evidence requirement | Can support VERIFIED claim? |
|---|---|---|---|
| **VERIFIED** | Direct cryptographic or observational evidence supports the claim. | At least one evidence_reference with `supports == true` and `sufficiency == "sufficient"`, verified against trusted keys. | Yes |
| **INFERRED** | Claim follows from verified evidence via a defined procedure, but with residual uncertainty. | Supporting evidence exists but has a gap (e.g., witness not fully independent, single machine). | No — claim cannot be VERIFIED if any required dimension is INFERRED |
| **UNKNOWN** | No evidence available; claim neither supported nor refuted. | No evidence_reference, or all references have `sufficiency == "insufficient"`. | No |
| **BLOCKED** | Verification was attempted but could not complete. | Evidence exists but verification failed (e.g., witness unavailable, signature unverifiable). | No |
| **CONTRADICTED** | Evidence directly refutes the claim. | At least one evidence_reference with `supports == false`. | No — claim is refuted |

### 3.1 Verdict strength rule

A claim's overall assurance verdict is **never stronger than its weakest supporting evidence dimension**. Specifically:

- If any required dimension is `CONTRADICTED`, the claim is `CONTRADICTED`.
- If any required dimension is `BLOCKED`, the claim cannot exceed `BLOCKED`.
- If any required dimension is `UNKNOWN`, the claim cannot exceed `UNKNOWN`.
- If any required dimension is `INFERRED`, the claim cannot exceed `INFERRED`.
- The claim is `VERIFIED` only if all required dimensions are `VERIFIED`.

### 3.2 Example: 18% performance improvement claim

Consider the claim: *"My modification improved performance by 18% without changing existing functionality."*

| Dimension | Status | Evidence | Limitation |
|---|---|---|---|
| authorization_validity | VERIFIED | Grant signed, action allowed | None |
| source_provenance | VERIFIED | Source hash matches baseline; scope respected | Single revision only |
| execution_identity | VERIFIED | Evaluator hash matches baseline; sandbox config recorded | Windows Sandbox only |
| execution_isolation | INFERRED | Host OS witness observed no protected-path access | Not hypervisor-observed; single run |
| confidentiality | VERIFIED | Network disabled; no protected directory access | Single configuration |
| artifact_integrity | VERIFIED | SHA-256 of artifacts match manifest | Artifacts only, not process memory |
| evaluator_independence | VERIFIED | Evaluator hash matches baseline; nonce echoed | Single evaluator instance |
| measurement_validity | VERIFIED | Metric finite, non-saturated, in-domain | Single metric |
| statistical_confidence | VERIFIED | G > max(sigma_base, delta_min) across 3 seeds | Seeds on same machine |
| reproducibility | UNKNOWN | No replication_record exists | Not yet replicated |
| witness_trustworthiness | INFERRED | Host OS witness, isolated_from_experimenter=true | Host not independently attested |

**Overall claim verdict:** `INFERRED` (reproducibility is UNKNOWN; execution_isolation and witness_trustworthiness are INFERRED).

The capsule would **not** say `PASS`. It would say: *"This claim is INFERRED. Artifact integrity, execution identity, and measurement validity are VERIFIED. Reproducibility is UNKNOWN (not yet tested). Execution isolation and witness trustworthiness are INFERRED (host OS witness only, single run)."*

---

## 4. Relationship to Claim-Bound Evidence

Each assurance verdict references its supporting evidence via `evidence_references`. The verdict's `limitations` field must explicitly state what the verdict does **not** establish:

- `artifact_integrity: VERIFIED` does **not** establish `execution_isolation`.
- `execution_identity: VERIFIED` does **not** establish `evaluator_independence`.
- `measurement_validity: VERIFIED` does **not** establish `statistical_confidence`.
- `statistical_confidence: VERIFIED` does **not** establish `reproducibility`.
- `witness_trustworthiness: VERIFIED` does **not** establish universal isolation.

These relationships are machine-verifiable invariants (protocol spec §2.2, rules R1–R6).

---

## 5. No Global Score

IAAF never computes a single universal security or correctness score. The following are **prohibited**:

- Averaging dimension statuses into a single number.
- Mapping statuses to a "trust level" (e.g., "Level 3 assurance").
- Issuing a `PASS`/`FAIL` binary for the entire experiment.
- Claiming that one verified dimension implies another.

The output of IAAF verification is always: **which claims were verified, which remain uncertain, and why.** The consumer of the Evidence Capsule decides whether the assurance level is sufficient for their purpose.
