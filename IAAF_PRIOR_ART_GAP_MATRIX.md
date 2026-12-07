# IAAF Prior-Art Gap Matrix

**Status:** Specification draft (Phase 3.11.15) — no production code modified, no commits.
**Source repository:** `D:\IAAF`, Git HEAD `cbc7df02b8eab28f59a03005bf18cdeb15b40eb8`, branch `master`.

---

## 1. Purpose

For every IAAF protocol capability, this matrix identifies the closest counterpart in prior art. Capabilities already solved elsewhere are marked as overlap. IAAF does **not** claim uniqueness for any feature merely because it gives it a different name. Differentiation comes from the integrated, interoperable protocol with precise verification semantics — not from renamed components.

## 2. Mandatory comparison targets

| Project | URL | Nature | Key capabilities relevant to IAAF |
|---|---|---|---|
| Singularis | https://github.com/abrar2030/Singularis | Self-improving coding agent with frozen evaluator | Evolving genome, frozen evaluator, 28 built-in tasks, bootstrap + sign-flip statistics, signed records, container stack |
| autoresearch (Gyubin) | https://github.com/Gyubin/autoresearch | Autonomous research loop with trustworthy evaluators | orchestrator, research_contract.yaml, 3-way splits, blind gate, LLM coder with guard, literature engine, successive halving, pairwise SciNav gate, multi-seed bootstrap CI, claim-evidence ledger, deterministic report, Docker ContainerSandbox |
| arbor | https://github.com/Ardynai/arbor | Generalist autonomous research agent with hypothesis-tree refinement | Coordinator + Executor, 6-step arbor cycle, git worktree per experiment, human-in-the-loop, CLI + Agent Skill Suite, dashboard |
| autoresearch (hugoferreira) | https://github.com/hugoferreira/autoresearch | Autonomous scientific research over codebases | Go CLI, .research/ durable substrate, hypothesis→experiment→observe→analyze→conclude, strict-mode firewall, independent gate reviewer, dual baseline, BCa bootstrap CI, Mann-Whitney U, content-addressed artifacts |
| pi-rsi | https://github.com/xiehuanyi/pi-rsi | Auto-research harness with tree search + handoffs | rsi CLI, sequential research loop, setup noise calibration + reviewer, frozen evaluator, proxy quality ledger (PROXY.md), three-layer research Wiki, job daemon |
| agent-custody | https://github.com/svayatta/agent-custody | Proof of what AI agents did; gateway authorization | Gateway (Cedar/Rego policy), signed receipts, Merkle transparency log, offline verifier, door (site API proxy), egress witness, governed memory |
| agenttrial | https://github.com/tang-vu/agenttrial | Evidence layer for agent marketplaces | 13-state pipeline, sealed plan before execution, hash-chained events, evidence Merkle root, Ed25519 receipt, Base Sepolia EAS anchor, browser-local verifier, A2A adapter |
| agentci | https://github.com/jinngimk-lang/agentci | Evidence-first CI and sandbox evidence verification | sandbox doctor, sandbox verify, canonical S0 EvidenceEnvelope, fail-closed contract, canonical TestCases, red-control fixtures, schemas v0alpha1 |

---

## 3. Capability-by-capability gap matrix

| IAAF capability | Closest prior-art | Implemented there? | Tested there? | Independently verified? | Overlap? | IAAF differentiation |
|---|---|---|---|---|---|---|
| **Content-addressed evidence** | agentci (canonical EvidenceEnvelope), svayatta (Merkle log), agenttrial (Merkle root) | Yes | Yes | Yes (agentci, agenttrial) | **High** | None — do not claim as unique |
| **Signed receipts / attestations** | svayatta (signed receipts), agenttrial (Ed25519 receipt) | Yes | Yes | Yes (agenttrial on Base Sepolia) | **High** | None |
| **Offline verification** | svayatta (offline verifier), agenttrial (browser-local verifier) | Yes | Yes | Partially | **High** | None |
| **Sandbox isolation** | Gyubin (Docker ContainerSandbox), pi-rsi (frozen evaluator), agentci (sandbox verify) | Yes | Yes | Partially | **High** | None |
| **Multi-seed statistics** | Gyubin (paired bootstrap CI), hugoferreira (BCa bootstrap + Mann-Whitney U) | Yes | Yes | Partially | **Medium-High** | IAAF's epsilon0/delta_min distinction is thoughtful but not novel |
| **Signed charter/grant** | svayatta (grant + Cedar/Rego), agentci (trust policy) | Yes | Yes | Partially | **High** | None |
| **Hypothesis pre-registration** | Gyubin (hypothesis certificate), hugoferreira (hypothesis) | Yes | Yes | Partially | **Medium** | IAAF makes falsifier mandatory |
| **Scope restriction (target.*)** | Gyubin (protected paths), hugoferreira (constraint instruments), arbor (plugins) | Yes | Yes | Partially | **High** | None |
| **CAS merge via git refs** | Gyubin (ff-only merge), arbor (trunk merge), pi-rsi (commit before eval) | Yes | Yes | Partially | **High** | None |
| **Durable event log (JSONL + fsync)** | Gyubin (ledger.jsonl), hugoferreira (events.jsonl), pi-rsi (events.jsonl) | Yes | Yes | Partially | **High** | None |
| **Explicit limitation disclosures** | Gyubin (D2-A disclosures), hugoferreira (strict firewall) | Yes | Yes | Partially | **Medium** | IAAF's D2-A disclosures are candid but not unique |
| **Claim-evidence ledger** | Gyubin (claims.jsonl), hugoferreira (lesson layer), pi-rsi (Wiki L3) | Yes | Yes | Partially | **Medium-High** | IAAF's evidence-to-claim invariants (R1–R6) are formalized but conceptually similar |
| **Independent execution witness** | svayatta (gateway for tool calls) | Partially | Yes | Partially | **Medium** | svayatta witnesses tool calls; IAAF witnesses experiment execution lifecycle. No prior art combines independent witness + experiment execution + observation source hierarchy |
| **Claim-specific assurance vector** | agentci (UNVERIFIED/ELIGIBLE/PASS), Gyubin (D2-A disclosures) | Yes | Yes | Partially | **High** | IAAF's 5-level taxonomy with explicit limitations per dimension is formalized but conceptually overlapping |
| **Evidence Capsule (unified signed package)** | svayatta (Merkle log + receipts), agenttrial (sealed plan + receipt) | Yes | Yes | Partially | **Medium** | No prior art unifies all experiment evidence types (charter, grant, hypothesis, execution, witness, evaluator, artifacts, replication) into one portable capsule with claim-specific verdicts |
| **Cross-backend replication record** | pi-rsi (PROXY.md dev/forecast/official), Gyubin (multi-seed reproduction) | Partially | Yes | No | **Medium** | pi-rsi tracks agreement on same machine; IAAF specifies cross-backend replication creating new linked evidence |
| **Claim-and-evidence graph** | Gyubin (ledger + hyp/* branches + insight_memory), pi-rsi (Wiki layers), arbor (Idea Tree) | Yes | Yes | Partially | **High** | IAAF formalizes the graph (hypothesis→intervention→execution→observation→artifact→evaluator→conclusion→contradiction) but conceptually overlapping |
| **Nonce-bound evaluator attestation** | None found | No | N/A | N/A | **Low** | Genuine differentiation: fresh nonce per evaluation echoed by evaluator prevents replay/forgery |
| **Observation source hierarchy** (guest < host < witness < external) | None found | No | N/A | N/A | **Low** | Genuine differentiation: explicit ranking of evidence provenance strength |
| **Verdict-strength rule** (weakest dimension caps claim) | None found | No | N/A | N/A | **Low** | Genuine differentiation: formal rule that no claim exceeds its weakest evidence dimension |

---

## 4. Already solved — do not claim as unique

The following capabilities are fully implemented and tested in prior art. IAAF must **not** describe them as novel:

1. **Content-addressed evidence with hashes** — agentci, svayatta, agenttrial
2. **Signed, verifiable receipts** — svayatta, agenttrial
3. **Offline verification without trusting the producer** — svayatta, agenttrial
4. **Sandbox isolation (Docker/container)** — Gyubin, pi-rsi
5. **Multi-seed statistical comparison** — Gyubin, hugoferreira
6. **Signed charter/grant with policy** — svayatta, agentci
7. **Durable append-only event log** — Gyubin, hugoferreira, pi-rsi
8. **CAS merge via git refs** — Gyubin, arbor, pi-rsi
9. **Claim-evidence tracking** — Gyubin, hugoferreira, pi-rsi
10. **Explicit limitation disclosures** — Gyubin, hugoferreira

---

## 5. Genuine differentiation candidates

These are capabilities where IAAF has either no close prior-art counterpart or a meaningfully different formulation:

| Capability | Why differentiated | Prior-art gap |
|---|---|---|
| Nonce-bound evaluator attestation | Fresh nonce per evaluation, echoed by evaluator, blocks replay/forgery | No prior art found with nonce binding |
| Observation source hierarchy | Explicit ranking: guest_telemetry < host_observed < witness_observed < external_attestation | No prior art found with ranked provenance |
| Verdict-strength rule | No claim exceeds its weakest evidence dimension | No prior art found with formal weakest-dimension rule |
| Unified Evidence Capsule | Single capsule binding charter+grant+hypothesis+execution+witness+evaluator+artifacts+replication with claim-specific verdicts | agenttrial and svayatta cover subsets but not the full experiment evidence set |
| Cross-backend replication record | New linked evidence per replication, never overwriting original, explicit agreement/disagreement | pi-rsi tracks agreement on same machine only; no cross-backend specification |

**Honest assessment:** Even these "differentiation candidates" are incremental improvements, not fundamental breakthroughs. IAAF's genuine value is in the **integration** — a portable, offline-verifiable protocol that combines all evidence types with precise, machine-verifiable semantics. No single prior art implements the complete stack.

---

## 6. Honest novelty statement

IAAF does not claim to be globally unique in any individual component. Every component has a prior-art counterpart. IAAF's differentiation, if any, is:

1. **Integration**: A single protocol unifying charter, grant, hypothesis, execution identity, source provenance, witness attestation, evaluator attestation, artifact manifest, claim, evidence reference, assurance verdict, replication record, and Evidence Capsule.
2. **Precision**: Machine-verifiable invariants (R1–R6) and verdict-strength rule that prevent overclaiming.
3. **Claim-specific assurance**: No global score; each dimension independently evaluated with explicit limitations.
4. **Witness independence**: Explicit `isolated_from_experimenter` flag and downgrade rules.

These are meaningful but incremental. IAAF must not overstate its novelty.
