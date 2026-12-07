# IAAF Implementation Mapping

**Status:** Specification draft (Phase 3.11.15) — no production code modified, no commits.
**Source repository:** `D:\IAAF`, Git HEAD `cbc7df02b8eab28f59a03005bf18cdeb15b40eb8`, branch `master`.

---

## 1. Purpose

Maps the IAAF Protocol Specification to existing IAAF components. Every component is classified as:

- **Reuse unchanged** — no modification needed
- **Extend** — additive changes only, backward-compatible
- **Replace** — component is superseded by protocol object
- **Retire** — component removed, functionality absorbed elsewhere
- **Not yet implemented** — new component required

**Constraint:** Working Sandbox, provider, cryptographic, and orchestration infrastructure is preserved unless the protocol requires a justified change.

---

## 2. Component mapping table

| IAAF component | File | Protocol object | Classification | Required change |
|---|---|---|---|---|
| Charter | `iaaf/policy/charter.py` | Experiment Charter (§1.3) | Extend | Add `heldout_access`, `network_allowed`, `clipboard_allowed`, `witness_required` fields; add signature/key_id; make immutable/sealable |
| AuthorizationPolicy | `iaaf/policy/authorization.py` | Authorization Grant (§1.4) | Extend | Add time-bounding, expiration, revocation list hash, signed grant format |
| BudgetLedger | `iaaf/policy/budget.py` | (charter fields) | Reuse unchanged | No change — rounds_cap, eval_timeout_s already map to charter fields |
| InterruptSupervisor | `iaaf/policy/interrupt.py` | (governance) | Reuse unchanged | No change — cooperative stop remains; D2-B enforcement future work |
| EventWriter | `iaaf/context/events.py` | (evidence log) | Extend | Add evidence levels (VERIFIED/INFERRED/UNKNOWN/BLOCKED/CONTRADICTED) per event; add source field |
| Hypothesis | `iaaf/context/hypothesis.py` | Hypothesis Registration (§1.5) | Extend | Add mandatory `falsifier`, `minimal_test`, `supporting_evidence_ids`, `nearest_prior_work`, signature |
| ICMContext | `iaaf/context/icm.py` | (evidence levels) | Reuse unchanged | EVIDENCE_LEVELS already includes VERIFIED/INFERRED/UNKNOWN/BLOCKED; add CONTRADICTED |
| WorktreeManager | `iaaf/execution/worktree.py` | (execution workspace) | Reuse unchanged | No change — git worktrees already used |
| ScopeValidator | `iaaf/execution/scope.py` | Source Provenance (§1.7) | Extend | Add runtime file-access monitoring hook for witness; currently final-diff only (docs admit limitation) |
| AtomicMerge | `iaaf/execution/merge.py` | (merge governance) | Reuse unchanged | No change — CAS merge already implemented |
| Manifest (build_manifest) | `iaaf/verification/manifest.py` | Execution Identity (§1.6) + Source Provenance (§1.7) | Extend | Add sandbox_config_hash, sandbox_backend, nonce binding; evaluator hash comparison already exists |
| ArtifactIntegrity | `iaaf/verification/integrity.py` | Artifact Manifest (§1.10) + Assurance (artifact_integrity) | Reuse unchanged | SHA-256 equality already implemented |
| Statistical (accept_noisy/deterministic) | `iaaf/verification/statistical.py` | Assurance (statistical_confidence) | Reuse unchanged | G, delta_min, epsilon0 already implemented |
| SimplicityPolicy | `iaaf/verification/simplicity.py` | (complexity dimension) | Reuse unchanged | No change |
| ProvisionalReport | `iaaf/verification/report.py` | Assurance Verdict (§1.12) | Replace | Replace with claim-specific assurance verdicts (5 statuses, per-dimension, no global score) |
| Guardrail | `iaaf/verification/guardrails.py` | Assurance (measurement_validity) | Reuse unchanged | Finite/non-saturated/domain checks already implemented |
| VM sandbox (sandbox.py) | `iaaf/vm/sandbox.py` | Execution Identity + Witness Attestation | Extend | Add witness observation hook; sandbox_config_hash; completion.json already added in Phase 3.11.13/3.11.14 |
| VM launcher | `iaaf/vm/launcher.py` | Execution Identity + Evaluator Attestation | Extend | Add nonce issuance/echo; evaluator attestation with signature; completion record validation already added |
| VM exchange | `iaaf/vm/exchange.py` | Artifact Manifest (§1.10) | Extend | Already separates diagnostics from experiment artifacts (Phase 3.11.13); add role classification |
| Orchestrator | `iaaf/orchestrator.py` | (experiment lifecycle) | Extend | Issue nonces; seal Evidence Capsule; coordinate witness + evaluator + verifier |
| CLI | `iaaf/cli.py` | (capsule commands) | Extend | Add `iaaf capsule seal`, `iaaf capsule verify`, `iaaf witness register` commands |
| Providers | `iaaf/providers/` | (agent runtime interface) | Reuse unchanged | Provider model already accepts different runtimes |
| Anchor | `iaaf/anchor/` | (capsule anchoring) | Reuse unchanged | Existing local mock + HTTP remote anchor can seal capsules |

---

## 3. Components NOT YET IMPLEMENTED (new components)

| New component | Protocol section | Responsibility | Dependencies |
|---|---|---|---|
| Independent Execution Witness | §3 (Witness protocol) | Observes process lifecycle, file access, network, resources, artifacts from outside experimenter boundary | Host OS / hypervisor access; Ed25519 signing; trust roots |
| Evidence Capsule assembler | §5 (Capsule design) | Binds charter, grant, claims, evidence, verdicts into signed package | All protocol objects; signature library |
| Claim Verifier | §2 (Verification) | Offline verification of capsule: signatures, hash chain, evidence levels, claim-specific assurance | All protocol objects; verification logic |
| Replication Engine | §6 (Replication) | Cross-backend replay; agreement/disagreement recording | Execution backend abstraction; comparison logic |
| Research & Promotion Engine | (Governance) | Human-in-the-loop approval; budget; stop; promotion decision | Owner token; capsule review UI/CLI |

---

## 4. Reuse vs. new construction estimate

| Category | Components | Count | Notes |
|---|---|---|---|
| Reuse unchanged | BudgetLedger, InterruptSupervisor, ICMContext, WorktreeManager, AtomicMerge, ArtifactIntegrity, Statistical, SimplicityPolicy, Guardrail, Providers, Anchor | 11 | No changes needed |
| Extend | Charter, AuthorizationPolicy, EventWriter, Hypothesis, ScopeValidator, Manifest, VM sandbox, VM launcher, VM exchange, Orchestrator, CLI, ProvisionalReport→replace | 12 | Additive changes; backward-compatible where possible |
| Replace | ProvisionalReport | 1 | Replaced by Assurance Verdict model |
| New | Witness, Capsule assembler, Claim Verifier, Replication Engine, Research & Promotion Engine | 5 | Must be built |

**Key point:** ~65% of components can be reused unchanged. The new work is concentrated in the witness, capsule, verifier, replication, and promotion components — exactly where IAAF's differentiation lies.

---

## 5. Migration principles

1. **No breaking changes to existing tests.** The 157 existing tests must continue to pass.
2. **Backward-compatible schema evolution.** New fields are optional where possible; `schema` version field enables forward compatibility.
3. **Preserve working Sandbox integration.** The LogonCommand, completion.json, read-only mappings, and file stability checking (Phases 3.11.12–3.11.14) are preserved and extended, not replaced.
4. **Fail-closed verification.** If any required evidence or signature is missing, verification fails closed (BLOCKED), never opens.
5. **No percentage estimates.** The protocol does not claim a specific percentage of "new implementation needed" until dependency and migration analysis is complete — this mapping provides that analysis basis.

---

## 6. Implementation order (suggested)

1. **Phase 3.11.15 (current):** Protocol specification (this document + schemas). No code changes.
2. **Next:** Extend Charter, AuthorizationPolicy, Hypothesis with new fields; add CONTRADICTED to ICM EVIDENCE_LEVELS.
3. **Next:** Implement Evidence Capsule assembler + Claim Verifier (offline verification).
4. **Next:** Implement Independent Execution Witness.
5. **Next:** Implement Replication Engine.
6. **Next:** Implement Research & Promotion Engine (human-in-the-loop).
7. **Final:** Update Orchestrator and CLI to seal and verify capsules.
