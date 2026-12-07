# IAAF Strategic Architecture Review
## Proof-Carrying Autonomous Experimentation

**Status:** Review phase — no production code modified, no commits created.
**Source:** IAAF repository HEAD `cbc7df02b8eab28f59a03005bf18cdeb15b40eb8` (branch `master`).

---

## 1. Executive Verdict on Current IAAF Differentiation

**Current IAAF is not meaningfully differentiated.** It is a conventional autonomous research loop: mutate target → evaluate → accept/reject on gain → merge via CAS. Every core component has a direct counterpart in prior art, and none of IAAF's current capabilities constitute a novel protocol.

The closest structural equivalents already exist:

| IAAF component | Closest prior-art counterpart | Overlap assessment |
|---|---|---|
| Orchestrator (mutate→eval→accept→merge) | Gyubin/autoresearch (orchestrator.py), Ardynai/arbor (Coordinator), xiehuanyi/pi-rsi (orchestrator.py), jinngimk-lang/agentci (sandbox verify) | **High overlap** — all run sequential or parallel experiment loops with keep/reject |
| ScopeValidator (target.* only) | Gyubin/autoresearch (protected paths, pre-tool hook), hugoferreira/autoresearch (constraint instruments), Ardynai/arbor (plugins) | **High overlap** — path restriction is a solved, common pattern |
| AtomicMerge (git update-ref CAS) | Gyubin/autoresearch (ff-only merge), Ardynai/arbor (trunk merge), hugoferreira/autoresearch (isolated worktrees) | **High overlap** — CAS merge via git refs is standard |
| BudgetLedger (rounds cap, wallclock) | Gyubin/autoresearch (budget), xiehuanyi/pi-rsi (budget stop), hugoferreira/autoresearch (budget gates) | **High overlap** — budget ledgers are table stakes |
| ArtifactIntegrity + manifest (bundle sha256) | Gyubin/autoresearch (protection manifest SHA-256), jinngimk-lang/agentci (canonical evidence contract), svayatta/agent-custody (Merkle transparency log + signed receipts) | **High overlap** — content-addressed integrity manifests are common |
| ProvisionalReport (D2-A disclaimer) | Gyubin/autoresearch (Phase 5 report with disclosures), hugoferreira/autoresearch (strict conclusion firewall) | **Medium overlap** — honest limitation disclosures exist elsewhere |
| EventWriter (JSONL + fsync) | Gyubin/autoresearch (ledger.jsonl), hugoferreira/autoresearch (events.jsonl content-addressed), xiehuanyi/pi-rsi (events.jsonl) | **High overlap** — durable append-only event logs are standard |
| InterruptSupervisor (stop file) | hugoferreira/autoresearch (pause/resume verbs), xiehuanyi/pi-rsi (stop conditions) | **Medium overlap** — cooperative stop files are common |
| AuthorizationPolicy (auto vs owner) | svayatta/agent-custody (grant + Cedar/Rego policy), jinngimk-lang/agentci (trust policy) | **Low overlap** — IAAF's token-based model is simpler than agent-custody's signed grant + policy engine |

**Where IAAF currently has genuine (but narrow) differentiation:**
- **D2-A honesty**: The explicit disclosure that D2-A provides *only* artifact integrity and nothing else (no isolation, no confidentiality, no certification, no enforceable interrupt) is unusually candid. Most prior art either overclaims or buries limitations.
- **Windows Sandbox integration**: The LogonCommand-based guest execution with read-only input/runtime mappings and read-write output mapping is a working, verified isolation boundary. This is concrete and tested — but it is *infrastructure*, not a differentiated research protocol.

**The strategic problem:** IAAF's current value proposition ("independently defensible claims of improvement") is already claimed, implemented, and tested by Gyubin/autoresearch, hugoferreira/autoresearch, Ardynai/arbor, and xiehuanyi/pi-rsi. IAAF does not yet offer a *proof-carrying* evidence package — it offers provisional artifact integrity plus a disclaimer. That is not enough to justify a separate identity.

---

## 2. Prior-Art Comparison Matrix

The table below distinguishes advertised vs. implemented vs. tested vs. independently verified vs. unverified/aspirational for each mandatory comparison target.

| Project | Advertised | Implemented | Tested | Independently verified | Unverified/aspirational |
|---|---|---|---|---|---|
| **Singularis** (abrar2030) | Self-improving coding agent: agents rewrite own source, frozen evaluator keeps improvements if higher | Evolving genome (prompt+tools+loop), frozen evaluator in `code/backend/`, 28 built-in tasks (train/heldout/fresh/swebench), bootstrap + sign-flip statistics, two-tier tamper scan, token metering outside genome, signed records, container stack | 240+ tests, end-to-end with scripted models, eval forgery attacks all fail closed, SWE-bench adapter verified on synthetic instance | Containment verified via `isolation-check`; statistics verified; tamper resistance attacked in tests | Live model run not executed; real SWE-bench data not tried; container image never built; dashboard not run in real Chromium |
| **autoresearch** (Gyubin) | Autonomous research loop with trustworthy evaluators, blind admission gates, literature grounding; synthesis of Arbor/Gome/ERA/SciNav | `orchestrator.py`, `research_contract.yaml`, 3-way dev/gate/test splits, blind gate, LLM coder with PreToolUse guard, literature engine, successive halving, Gome momentum, pairwise SciNav gate, multi-seed paired bootstrap CI, claim-evidence ledger, deterministic report + SVG, cross-model codex reviewer, human approval gate, Docker `ContainerSandbox` | Phase drills 2-6 (test_phase2..6c), determinism/canary/blindness/laundering/injection tests, sandbox fail-closed tests | Gate-blindness enforced structurally; paired bootstrap CI reproducible from ledger; container sandbox mask tested (no Docker needed for drills) | Real literature API adapters only a Retriever shim (network run on separate host); coder family classification is keyword-matching; codex reviewer is opt-in advisory, never blocks report |
| **arbor** (Ardynai / RUC-NLPIR) | Generalist autonomous research agent; hypothesis-tree refinement; cumulative search; Idea Tree propagates insights | Coordinator + Executor agents, 6-step arbor cycle (observe/ideate/select/dispatch/backprop/decide), git worktree per experiment, dev/test discipline, human-in-the-loop modes, CLI + Agent Skill Suite (Codex/Claude Code), plugins, dashboard, checkpoint/resume | Evaluated on 6 tasks (optimizer design, architecture, Terminal-Bench, BrowseComp, search data, math data) claiming wins vs Codex/Claude Code; MLE-Bench Lite 86.36% Any-Medal | Results from paper arxiv:2606.11926; claims are paper results, not independently reproduced here | Long-horizon cumulative search at scale not independently verified; skill suite "less complete than CLI" per own docs |
| **autoresearch** (hugoferreira) | Autonomous scientific research over codebases; falsifiable hypotheses, instrument-backed experiments, statistically-sound conclusions via Claude Code/Codex | Go CLI (`autoresearch`), `.research/` durable substrate, hypothesis→experiment→observe→analyze→conclude, strict-mode firewall (CI crossing zero downgrades supported→inconclusive), independent gate reviewer, dual baseline (absolute + incremental), BCa bootstrap CI, Mann-Whitney U, content-addressed artifacts, dashboard TUI | 217 commits, full loop operational per README; worked example (FIR filter cortex-m4-synth) | Statistics (BCa bootstrap, Mann-Whitney U) described; dual-baseline comparison described; no independent reproduction evidence in README | Real-world deployment scale unverified; TUI/read-only constraint self-reported |
| **pi-rsi** (xiehuanyi) | Auto-research harness: tree search + handoffs + frozen evaluators around headless coding agents (pi, Grok CLI) | `rsi` CLI, sequential research loop over search tree, setup noise calibration + reviewer, worker→measure→analyze→course-correction, frozen evaluator (separate copy), proxy quality ledger (PROXY.md), three-layer research Wiki, job daemon with GPU scheduling, tree.html explorer | 42 commits, CASMI26 case study (4-day run, 0.307→0.4197 MRR), airline satisfaction real experiment archived | Case studies documented with interactive score charts and search trees; proxy misalignment identified and fixed in harness | Single workstation (RTX 3090 + 2080 Ti); no cross-backend certification; no signed receipts |
| **agent-custody** (svayatta) | Proof of what AI agents did; gateway authorizes actions before they run; signed receipts in Merkle transparency log; governed memory | Gateway (Cedar/Rego policy), signed receipts, Merkle log, offline verifier, door (site API proxy), egress witness, governed memory (fact ledger citing receipts), Claude Code hook, GitHub Action, GitHub Marketplace action | 501 commits, 118 stars, 14 forks, CI/CD, refund demo, agent-admitted demo, tutorials 59 & 65 | Receipts verified with public keys; edited receipts detected; threat model documented | Hosted log is a separate service; no backend certified as secure; real deployment scale unverified |
| **agenttrial** (tang-vu) | Evidence layer for agent marketplaces; sealed adversarial trials, deterministic assertions, signed receipts verifiable by anyone | 13-state pipeline, sealed plan before execution, hash-chained events, evidence Merkle root, Ed25519 receipt, browser-local verifier, Base Sepolia EAS anchor, OpenAI provider abstraction, A2A adapter, PostgreSQL durable queue | 97 commits, live product at agenttrial.tangvu.dev, production EAS receipt anchored on Base Sepolia, head-to-head benchmark | Production receipt verified on EAS explorer; browser-local verifier implemented; tamper demo with first-mismatch reporting | Marketplace adoption unverified; no independent third-party audit cited |
| **agentci** (jinngimk-lang) | Evidence-first CI and sandbox evidence verification for AI agents; reject false-PASS claims; build toward independently reproducible cross-backend verification | `sandbox doctor` (readiness discovery), `sandbox verify` (canonical S0 EvidenceEnvelope validation), fail-closed evidence contract, canonical TestCases and red-control fixtures, schemas (certification/authority/receipt v0alpha1) | 136 commits, installed CLI, schemas + validator scripts, regressions for false-PASS mutations | S0 evidence core implemented; "valid evidence ≠ PASS" explicitly distinguished; trust roots verifier-pinned | No backend certified; `ELIGIBLE ≠ PASS`; cross-backend execution `UNVERIFIED` until externally observed from two materially different backends |

**Mandatory comparison targets not found / not accessible:** None — all 8 projects were fetched and reviewed.

**Additional close project discovered during research:** None beyond the 8 mandatory targets. The 8 projects collectively cover the full design space IAAF is considering (research loops, sandbox verification, evidence receipts, agent custody).

---

## 3. Current Architecture Overlap Assessment

### 3.1 Component-by-component overlap

| IAAF component | Current implementation | Prior-art overlap | Novelty remaining |
|---|---|---|---|
| Charter | Goal, target, direction, delta_min, scope_globs, DISCLOSURES_D2A | Gyubin (research_contract.yaml), hugoferreira (goal set), Ardynai (research_config.yaml) | **None** — contract with disclosures is common |
| AuthorizationPolicy | Auto-allowed set vs owner-required set, token check | svayatta (grant + Cedar/Rego), jinngimk (trust policy) | **Low** — IAAF's model is simpler, not novel |
| BudgetLedger | Rounds cap, wallclock cap, token/cost estimates | Gyubin (budget), pi-rsi (budget stop), hugoferreira (budget gates) | **None** |
| EventWriter | JSONL append + fsync, recovery with synthesized terminals | Gyubin (ledger.jsonl), hugoferreira (events.jsonl), pi-rsi (events.jsonl) | **None** |
| Hypothesis | round_id, statement, predicted_direction, predicted_delta | Gyubin (hypothesis certificate with falsifier), hugoferreira (hypothesis with min_effect) | **None** — IAAF lacks falsifier |
| InterruptSupervisor | Stop file, cooperative clear with token | hugoferreira (pause/resume), pi-rsi (stop conditions) | **None** — IAAF explicitly admits D2-A cannot enforce |
| WorktreeManager | git worktree add/branch per experiment | Gyubin (isolated worktrees), Ardynai (worktree per Executor), hugoferreira (worktree per experiment), pi-rsi (worktree per hypothesis) | **None** |
| ScopeValidator | Final diff check against allowed globs (target.*) | Gyubin (protected paths, pre-tool hook), hugoferreira (constraint instruments), Ardynai (plugins) | **None** — IAAF docs admit runtime monitoring is needed for strong enforcement |
| AtomicMerge | git update-ref --stdin CAS | Gyubin (ff-only merge), Ardynai (trunk merge), pi-rsi (commit before eval) | **None** — CAS merge via git refs is standard |
| Manifest (bundle sha256) | AST-import transitive hashing, env allowlist, external snapshots | Gyubin (protection manifest SHA-256, 22 files), pi-rsi (frozen evaluator separate copy), jinngimk (canonical evidence contract) | **Low** — IAAF's AST import tracing is somewhat thorough but not novel |
| ArtifactIntegrity | sha256 equality check | Gyubin (manifest verification), jinngimk (evidence contract), svayatta (signed receipts) | **None** — hash equality is basic |
| Statistical (accept_noisy/deterministic) | G = d*(mean_cand - mean_base), sigma vs delta_min vs epsilon0 | Gyubin (bootstrap + sign-flip), hugoferreira (BCa bootstrap + Mann-Whitney U), pi-rsi (noise band + practical threshold) | **Low** — IAAF's epsilon0/delta_min distinction is thoughtful but not novel |
| SimplicityPolicy | max_added_lines/branches, human_review fallback | Gyubin (fitness = score - token penalty), hugoferreira (no equivalent) | **Low** — complexity/gain tradeoff is common |
| ProvisionalReport | D2-A disclaimer + metrics | Gyubin (report with disclosures), hugoferreira (strict firewall) | **Medium** — explicit disclaimer is candid but common in honest systems |
| VM sandbox (Windows Sandbox) | LogonCommand, read-only input/runtime, read-write output, completion.json protocol | Gyubin (Docker ContainerSandbox with --network none, read-only rootfs, seed masking), pi-rsi (frozen evaluator), jinngimk (sandbox verify) | **Medium** — working Windows Sandbox integration is concrete and tested, but sandbox verification itself is not novel (jinngimk covers it) |

### 3.2 Structural conclusion

IAAF's current architecture is a **conventional D2-A research loop** with no unique architectural primitives. Every component maps to prior art with high overlap. The only defensible claims are:
1. D2-A transparency (explicit limitation disclosures) — candid but not a technical moat.
2. Windows Sandbox guest execution with completion protocol — tested infrastructure, but sandbox verification is a solved problem space (jinngimk/agentci covers canonical evidence contracts).

---

## 4. Candidate Differentiators and Closest Prior Art

### A. Experiment Evidence Capsule

**Proposed:** Authorization + budget + pre-registered hypothesis + falsifier + input/source provenance + runtime/execution provenance + independent witness records + evaluator/statistical evidence + artifact hashes + signed portable package + offline verification.

**Closest prior art:**
- Gyubin/autoresearch: claim-evidence ledger (claims.jsonl), multi-seed paired bootstrap, deterministic report, human approval gate, research_contract.yaml
- svayatta/agent-custody: signed receipts, Merkle transparency log, governed memory, offline verification with public keys
- agenttrial: sealed plan, hash-chained events, evidence Merkle root, Ed25519 receipt, Base Sepolia EAS anchor, browser-local verifier
- jinngimk-lang/agentci: canonical EvidenceEnvelope, fail-closed contract, canonical TestCases

**Degree of overlap:** **High.** Every element of the proposed capsule exists in prior art. svayatta covers signed receipts + offline verification; agenttrial covers sealed plans + Merkle roots + browser verification; Gyubin covers claim-evidence ledgers + statistical evidence.

**What would need to be genuinely different:** A *unified* capsule format that binds all elements (authorization, hypothesis, execution, evaluation, statistics, artifacts) into a single signed, portable, offline-verifiable package with explicit evidence levels (VERIFIED/INFERRED/UNKNOWN/BLOCKED — which IAAF's ICM already defines). None of the prior art unifies all of these in one capsule format with IAAF's evidence-level taxonomy.

**Implementation cost:** Medium. IAAF already has events.jsonl, manifest, integrity, statistical, report, and VM sandbox output. The missing pieces are: (1) falsifier in Hypothesis, (2) independent witness (outside experimenter control), (3) signed capsule bundling, (4) offline verification tool.

### B. Independent Execution Witness

**Proposed:** Operates outside experimenter's control boundary; observes process lifecycle, file access, network activity, resource limits, artifact production; distinguishes configured restrictions from observed enforcement; records own integrity/trust limitations.

**Closest prior art:**
- svayatta/agent-custody: gateway sits between agents and tools, Cedar/Rego policy decides before tool runs, signed receipts, governed memory ties beliefs to receipts
- jinngimk-lang/agentci: sandbox verify validates evidence envelopes; "valid evidence ≠ PASS"; trust roots verifier-pinned
- Gyubin/autoresearch: Docker ContainerSandbox with --network none, read-only rootfs, seed/ledger masking, ephemeral PID namespace — but this is *configured* isolation, not *observed* enforcement
- pi-rsi: frozen evaluator separate copy, proxy quality ledger (PROXY.md)

**Degree of overlap:** **Medium-High.** svayatta comes closest (gateway observes + authorizes before execution, signed receipts). But svayotta is about *tool call authorization*, not *experiment execution witnessing*. No prior art combines an independent witness that observes process lifecycle/file access/network during an experiment and distinguishes configured-from-observed restrictions.

**What would need to be genuinely different:** A witness component that runs separately from the experimenter (not just a configured sandbox backend) and produces its own signed observation log. IAAF's VM sandbox closes over the guest but does not have a separate witness process. The Windows Sandbox integration could be extended to emit a witness-observed event stream.

**Implementation cost:** High. Requires a separate process/service with its own trust boundary, signed observation protocol, and explicit trust-limitations recording.

### C. Claim-specific assurance vector

**Proposed:** Separately evaluates artifact integrity, execution identity, isolation, evaluator independence, statistical validity, reproducibility. No single global security score. Evidence states with explicit definitions and provenance.

**Closest prior art:**
- jinngimk-lang/agentci: "valid evidence ≠ PASS", ELIGIBLE ≠ PASS, UNVERIFIED until externally observed from two backends — this is the closest match to claim-specific assurance
- Gyubin/autoresearch: D2-A disclaimer lists what is NOT provided (isolation, confidentiality, certification, interrupt, blind held-out)
- hugoferreira/autoresearch: strict-mode firewall downgrades supported→inconclusive
- agenttrial: versioned 100-point scoring with coverage, confidence, critical findings, untested claims

**Degree of overlap:** **High.** jinngimk's explicit UNVERIFIED/ELIGIBLE distinction and Gyubin's D2-A disclosures already embody this principle. agenttrial's multi-dimension scoring is similar.

**What would need to be genuinely different:** IAAF's ICM evidence levels (VERIFIED/INFERRED/UNKNOWN/BLOCKED) could form the basis of a claim-specific assurance vector, but no prior art uses this exact 4-level taxonomy bound to individual claims. However, the *concept* of no-global-score is already established by jinngimk and Gyubin.

**Implementation cost:** Low-Medium. IAAF already has ICM evidence levels. The work is binding each claim to a level with provenance and exposing it per-claim rather than as a global score.

### D. Independent replication

**Proposed:** Replays candidate across independent machines/providers/backends; compares results and environment differences; records disagreement.

**Closest prior art:**
- Gyubin/autoresearch: multi-seed finalist reproduction (N seeds), paired bootstrap CI, but on the same machine/backend
- pi-rsi: noise calibration (baseline repeated to measure run-to-run noise), PROXY.md tracks dev/forecast/official delta agreement
- hugoferreira: dual baseline (absolute + incremental), but same machine

**Degree of overlap:** **Medium.** pi-rsi's PROXY.md (dev/forecast/official agreement) and Gyubin's multi-seed reproduction are close. But no prior art explicitly replays across *independent machines or backends* and records disagreement.

**What would need to be genuinely different:** Cross-backend replication (e.g., same candidate on Windows Sandbox vs Docker vs host subprocess) with explicit disagreement recording. IAAF's VM sandbox could be the first backend; adding a second backend enables this.

**Implementation cost:** High. Requires abstraction over execution backends and a replication comparison protocol.

### E. Claim-and-evidence graph

**Proposed:** Connects hypothesis, intervention, execution, observation, artifact, evaluator, conclusion, contradiction; preserves failed hypotheses and negative evidence.

**Closest prior art:**
- Gyubin/autoresearch: ledger.jsonl preserves all experiments (including rejected), hyp/* branches preserve non-merged work, insight_memory distills lessons, evidence.jsonl separate from ledger
- hugoferreira/autoresearch: lesson layer, frontier view, dead-end tracking
- pi-rsi: research Wiki (L0 agenda, L1 directions, L2 claims, L3 raw evidence), PROXY.md tracks belief revisions
- Ardynai/arbor: Idea Tree with pruned/harvested branches, insights propagate upward

**Degree of overlap:** **High.** Gyubin's ledger + hyp/* branches + insight_memory is the closest equivalent. pi-rsi's Wiki layers are similar. Ardynai's Idea Tree is structurally similar.

**What would need to be genuinely different:** An explicit graph data structure (not just append-only ledger) linking hypothesis→intervention→execution→observation→artifact→evaluator→conclusion→contradiction, with contradiction explicitly tracked. IAAF's events.jsonl is linear, not a graph.

**Implementation cost:** Medium. Requires a graph data model on top of the existing event log.

---

## 5. Proposed Architecture and Trust Boundaries

### 5.1 Architectural decision

**IAAF should become a protocol and assurance infrastructure that accepts different agent runtimes**, not an agent framework competing on hypothesis generation. The central output is a **Proof-Carrying Experiment Evidence Package** — an independently verifiable, offline-verifiable bundle for every autonomous experiment.

This decision is justified because:
- The research-loop agent space is crowded (Singularis, autoresearch×2, arbor, pi-rsi all implement mutate→eval→accept loops).
- The evidence/assurance space is less crowded (agent-custody covers tool authorization, agenttrial covers claim verification, jinngimk covers sandbox evidence — but none unify experiment evidence into a portable capsule).
- IAAF already has working VM sandbox execution and artifact integrity — these are reusable assets, not things to discard.

### 5.2 Central architectural primitives

| Primitive | Responsibility | Trust boundary | Can write | Can read | Can sign | Can evaluate/promote |
|---|---|---|---|---|---|---|
| **Charter Compiler** | Compiles goal/constraints/delta_min into a typed, immutable research contract | Outside experimenter | Human/operator | Everyone | No (human authorizes) | No — sets policy only |
| **Untrusted Experiment Executor** | Runs candidate in isolated worktree, executes mutation + evaluation | Inside sandbox boundary (Windows Sandbox / Docker / host subprocess) | Executor only (scoped to worktree) | Executor + Witness | No | No — produces raw results only |
| **Independent Execution Witness** | Observes process lifecycle, file access, network, resource limits, artifact production; produces signed observation log | Outside experimenter's control boundary | Witness only | Everyone | Yes (observation receipts) | No — observes, does not judge |
| **Independent Evaluator** | Runs frozen evaluator, computes metric, validates guardrails | Trusted, separate from executor | Evaluator only | Executor (read-only inputs) | Yes (metric receipt) | Yes (accept/reject on metric) |
| **Evidence Capsule** | Binds authorization, hypothesis, execution, evaluation, statistics, artifacts into signed portable package | Immutable after sealing | Capsule assembler | Everyone | Yes (capsule signature) | No — container only |
| **Claim Verifier** | Verifies capsule offline: signatures, hash chain, evidence levels, claim-specific assurance vector | Offline, independent | Verifier only | Capsule | Yes (verification receipt) | Yes (accept/reject capsule) |
| **Replication Engine** | Replays candidate across backends; records agreement/disagreement | Cross-backend | Engine only | Capsule + backends | Yes (replication receipt) | No — reports agreement matrix |
| **Research & Promotion Engine** | Human-in-the-loop: reviews capsule, approves promotion, manages budget/stop | Human-controlled | Human operator | Capsule + verification receipts | Yes (approval receipt) | Yes (promotion decision) |

### 5.3 Authority boundaries (who can do what)

- **Experimenter (agent runtime):** Proposes hypotheses, writes target code in worktree. Cannot modify evaluator, cannot access held-out data, cannot sign capsules, cannot promote.
- **Untrusted Experiment Executor:** Runs in sandbox. Can write only to its mapped output dir. Cannot read outside mapped input/runtime. Cannot sign.
- **Independent Execution Witness:** Runs outside experimenter boundary. Observes and signs. Cannot modify experiment or evaluator.
- **Independent Evaluator:** Trusted. Runs frozen evaluator, produces metric receipt. Cannot be modified by experimenter (bundle integrity verified).
- **Claim Verifier:** Offline, independent. Verifies capsule signatures, hash chain, evidence levels. Outputs verification receipt. Cannot modify capsule.
- **Replication Engine:** Cross-backend replays. Outputs agreement matrix. Cannot modify experiment.
- **Research & Promotion Engine:** Human operator. Reviews verified capsule, approves promotion, sets budget, issues stop. Holds owner token.

### 5.4 Data flow

```
Charter Compiler → Research Contract (immutable, typed)
     ↓
Research & Promotion Engine → authorizes round, sets budget
     ↓
Untrusted Experiment Executor → worktree + mutation + evaluation (in sandbox)
     ↓
Independent Execution Witness → signed observation log (process, file, network, artifacts)
     ↓
Independent Evaluator → frozen evaluator + metric receipt + guardrail validation
     ↓
Evidence Capsule → binds contract + hypothesis + witness log + metric + stats + artifacts → signed
     ↓
Claim Verifier → offline verification → verification receipt + claim-specific assurance vector
     ↓
Replication Engine → cross-backend replay → agreement matrix
     ↓
Research & Promotion Engine → review + approve/promote or reject
```

### 5.5 Reuse vs. new construction

| Component | Reuse from IAAF | Required changes |
|---|---|---|
| Charter | `iaaf/policy/charter.py` — add falsifier field, contract compilation | Add falsifier; make contract immutable/sealable |
| Authorization | `iaaf/policy/authorization.py` — token-based | Extend to signed grants (like agent-custody) |
| Budget | `iaaf/policy/budget.py` — rounds/wallclock | No change needed |
| Event log | `iaaf/context/events.py` — JSONL + fsync + recovery | Add evidence levels per event |
| Hypothesis | `iaaf/context/hypothesis.py` — statement/direction/delta | Add falsifier field |
| Worktree | `iaaf/execution/worktree.py` — git worktrees | No change |
| Scope | `iaaf/execution/scope.py` — final diff globs | Add runtime file-access monitoring (witness) |
| Merge | `iaaf/execution/merge.py` — CAS via update-ref | No change |
| Manifest | `iaaf/verification/manifest.py` — bundle sha256 | No change |
| Integrity | `iaaf/verification/integrity.py` — sha256 equality | No change |
| Statistical | `iaaf/verification/statistical.py` — G, delta_min, epsilon0 | No change |
| Simplicity | `iaaf/verification/simplicity.py` — complexity/gain | No change |
| Report | `iaaf/verification/report.py` — ProvisionalReport + D2-A disclaimer | Extend to claim-specific assurance vector |
| VM sandbox | `iaaf/vm/sandbox.py`, `launcher.py`, `exchange.py` — working LogonCommand + completion.json | Add witness observation hook; separate witness process |
| Runtime | `iaaf/runtime/` — minimal | Add process lifecycle observer |
| Providers | `iaaf/providers/` — mock + real adapters | Accept different runtimes as providers |

**New components to build:** Independent Execution Witness, Evidence Capsule, Claim Verifier, Replication Engine, Research & Promotion Engine (human-in-the-loop approval).

---

## 6. Threat Model and Failure Cases

| Threat | Current IAAF (D2-A) | Proposed architecture mitigation | Residual risk |
|---|---|---|---|
| Evaluator tampering | Bundle sha256 verified pre-eval | Witness observes evaluator process; evaluator runs separately | Witness compromise |
| Mutation scope violation | Final diff glob check (cannot detect reverted edits) | Witness observes file access in real time | Witness blind spots |
| Held-out data leakage | Not mapped (D2-A admits no confidentiality) | Witness observes file access; read-only runtime mapping | Covert channels |
| Metric forgery | Metric parsed from eval stdout | Evaluator signs metric receipt; witness observes | Evaluator compromise |
| Result manipulation | Not addressed | Capsule signature binds all artifacts; verifier checks hash chain | Capsule assembler compromise |
| Replayed/old results | Events have round_id + timestamps | Completion record bound to execution_id + round_id | Replay across experiments |
| Timeout-as-success | Not accepted (launch() returns failure) | Completion terminal_status must be "completed" | None |
| Guest process failure | Not accepted (terminal_status="failed") | Completion record validates terminal status | None |
| Stale completion marker | Not applicable (new protocol) | Completion bound to round_id + execution_id | None |
| Cross-contamination between rounds | Output dir cleaned per round | Round-scoped mappings + witness observation | None |
| Witness collusion with experimenter | Not applicable | Witness outside experimenter's control boundary | Social/operational |
| Global security score masking weaknesses | D2-A disclaimer lists limitations | Claim-specific assurance vector (no global score) | Verifier error |

---

## 7. MVP Implementation Roadmap

### Phase 1: Evidence capsule foundation (4-6 weeks)
- Add `falsifier` field to `Hypothesis` (iaaf/context/hypothesis.py)
- Add evidence levels (VERIFIED/INFERRED/UNKNOWN/BLOCKED) to `Event` (already in ICMContext; extend to Event)
- Implement `EvidenceCapsule` class: binds contract, hypothesis, witness log, metric receipt, artifacts into signed JSON package
- Implement `ClaimVerifier.verify(capsule)`: offline signature + hash chain validation
- CLI command: `iaaf capsule seal` and `iaaf capsule verify`

### Phase 2: Independent Execution Witness (6-8 weeks)
- Separate witness process that observes sandbox execution (Windows Sandbox event stream or Docker container events)
- Witness records: process start/exit, file accesses, network attempts, resource limits, artifact production
- Witness signs observation receipt; capsule includes witness receipt
- Distinguish configured restrictions (WSB XML) from observed enforcement (witness log)

### Phase 3: Claim-specific assurance vector (3-4 weeks)
- Replace/extend `ProvisionalReport` with per-claim assurance levels
- Claims: artifact_integrity, execution_identity, isolation, evaluator_independence, statistical_validity, reproducibility
- Each claim gets level: VERIFIED/INFERRED/UNKNOWN/BLOCKED + provenance source
- No global security score

### Phase 4: Replication engine (6-8 weeks)
- Abstract execution backend (Windows Sandbox, Docker, host subprocess)
- Replay candidate across ≥2 backends; compare metrics and environment
- Record agreement/disagreement; output replication receipt

### Phase 5: Research & Promotion Engine (4-6 weeks)
- Human-in-the-loop approval gate (exit 3 + request_id, like Gyubin/autoresearch)
- Capsule review UI/CLI; promotion decision with owner token
- Stop/budget enforcement with enforceable owner interrupt (D2-B)

**Total MVP estimate:** 23-32 weeks (can be parallelized: Phase 1 + Phase 2 can overlap).

---

## 8. Novelty Limitations and Remaining Research

### Limitations
1. **No global novelty claim is defensible.** Every individual component has prior-art overlap. The novelty, if any, is in the *integration* — a unified proof-carrying evidence capsule for autonomous experiments with claim-specific assurance vectors.
2. **Local signatures ≠ independent trust.** A host-generated signature (even Ed25519) only proves the signer saw the data, not that execution was isolated or trustworthy. The Independent Execution Witness is required for execution-trust claims.
3. **Artifact integrity ≠ confidentiality ≠ isolation.** IAAF's current D2-A explicitly separates these. The proposed architecture must maintain this separation — the Evidence Capsule reports each separately via the assurance vector.
4. **Finite test bounds.** Isolation tests verify specific paths/configurations, not universal isolation. The architecture document must state this explicitly (as D2-B remains provisional).

### Remaining research questions
- What minimal witness observation set is sufficient to claim execution isolation? (Process? File? Network? All three?)
- How to make the witness itself trustworthy without infinite regress? (Signed receipts + offline verification moves trust to the verifier, not the witness.)
- Cross-backend replication: how much environment difference is acceptable before results are "incompatible"?
- What is the UI/UX for a human reviewing a capsule? (Gyubin's approval gate is a starting point.)

---

## 9. Explicit Recommendations on What to Stop Building

| Stop building | Reason |
|---|---|
| **Competing on hypothesis generation quality** | Singularis, arbor, autoresearch×2, pi-rsi all already do this better or equally well. IAAF cannot win on "better agent" without massive investment. |
| **Claiming unique research-loop novelty** | The mutate→eval→accept→merge loop is table stakes with 5+ prior-art implementations. |
| **Rewriting working Sandbox/provider/crypto/orchestration** | These are already implemented and tested. The review explicitly prohibits this, and it's correct — reuse is the right call. |
| **Claiming D2-B/C readiness without isolation evidence** | D2-B remains provisional. Building certification claims on top of D2-A would repeat the overclaiming error of other projects. |
| **A single global security/trust score** | jinngimk/agentci explicitly rejects this (valid evidence ≠ PASS). Gyubin's D2-A disclosures list limitations separately. |

### What to start building instead
1. **Evidence Capsule** — the unifying portable package (IAAF's genuine gap vs. prior art).
2. **Independent Execution Witness** — the component no prior art fully implements for experiment execution (svayatta covers tool calls; agentci covers evidence validation; neither covers experiment witnessing).
3. **Claim-specific assurance vector** — IAAF's ICM evidence levels are a unique starting point here.
4. **Offline verification tool** — verify a capsule without trusting the experimenter (svayatta's offline verifier is the model, but for experiment capsules not tool calls).

---

## 10. Final Recommendation

**IAAF should pivot from "autonomous research loop" to "proof-carrying autonomous experimentation infrastructure."** The central product is the Evidence Capsule: a signed, portable, offline-verifiable package for every autonomous experiment. IAAF should accept different agent runtimes as inputs (provider model) and produce verifiable evidence as output.

**Do not** compete with Singularis/arbor/autoresearch on agent quality. **Do** differentiate on verifiability: every experiment ships with a capsule that anyone can verify offline, with claim-specific assurance levels (not a global score), backed by an Independent Execution Witness that operates outside the experimenter's control boundary.

The existing IAAF codebase (orchestrator, policy, context, execution, verification, VM sandbox) is ~80% reusable for this pivot. The ~20% new work (witness, capsule, verifier, replication, promotion engine) is where the genuine differentiation lies.

**Immediate next step:** Implement Phase 1 (Evidence Capsule + Claim Verifier) as a non-breaking addition to the existing codebase, then evaluate whether the witness and replication components justify the implementation cost.

---

*End of review. No production code was modified and no commits were created during this review.*
