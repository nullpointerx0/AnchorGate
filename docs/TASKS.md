# Task backlog

> **Sprint 5-11 Dec 2026:** follow `docs/WEEK_PLAN.md` and `prompts/01`-`07`. The backlog below is the longer-term plan; sprint prompts take priority where they differ.

How to use (people and AI agents):

- Pick the lowest-numbered `todo` task whose dependencies are `done` (or the one assigned to you).
- Read the "Read first" docs before writing code.
- A task is `done` only when every acceptance criterion holds and the definition of done in CLAUDE.md section 7 is met.
- Change status in this file in the same commit as the work: `todo` -> `doing` -> `done` (or `blocked: <reason>`).

Status legend: `done`, `doing`, `todo`, `blocked`. Owner = role from ROADMAP.md.

Sprint P3 benign look-alike (Part A): **done** — local subtype smoke and run-window reconciliation checks passed; Part B remains separately gated.

P5a Stage A backend: **doing** — local tests passed; home LAN check requires user.

Stage M (26 Dec 2026): M1 attribution setting, M2 NetBird peer, M4 explainer site: **done**. M3 unattended Test 2: **doing**; code and tests are merged, the live rehearsal and the overnight run remain. The AI-endpoint filter was measured and dropped (`results/m1/FILTER_COMPARISON.md`).

One-laptop Docker demo gateway (T3): **done**. The gateway image, lab isolation, header-only capture and recording shutdown were checked on Docker Desktop. The complete six-client run remains part of the separate feasibility work.

Claude Code Docker override (T7): **done for mocks**, with the `-ClaudeCode` launcher switch. Both gateway aliases, device attribution, payload checks, offline start, relay exit and the persistent login volume were exercised locally, plus one launcher start and stop without a login. The account sign-in is the remaining step.

Sprint P3 prompt 04: **doing** — collection robustness and overnight settings implemented; the 30-minute collection and 10-minute live exit checks still require human verification. Prompt 05 remains draft.

---

## Setup

### SETUP-01: Starter repo, Docker lab and baseline pipeline
- **Status:** done
- **Owner:** A
- **Result:** capture, SNI parsing, flow/session features, anchors, labeling, GBM + conformal + isolation forest, SQLite, REST API, mock services, 5 lab clients, Docker lab, Pi compose, unit tests, native and Docker smoke tests.

---

## Data

### DATA-01: Anchor wrappers for real agent frameworks
- **Status:** todo | **Owner:** A | **Week:** 2-3 | **Depends:** SETUP-01
- **Read first:** DATA_SPEC section 2, API section 1.7, EMULATION_AND_ETHICS
- **What:** for at least 3 agent frameworks (candidates: LangGraph, CrewAI, smolagents, OpenAI Agents SDK, Claude Agent SDK), write a wrapper that logs every LLM and tool HTTP request as an `Anchor` JSONL line. Prefer hooking the HTTP client (httpx event hooks) so the framework code is untouched. Put them in `src/anchorgate/lab/frameworks/<name>.py` with a runner `anchorgate lab-agent --framework <name> --task <task>`.
- **Acceptance:**
  - Each wrapper writes one anchor per HTTP request, with correct `src_ip`, times and sizes.
  - A 10-minute run through the Docker lab gives `label_purity` ≥ 0.95.
  - Works against Ollama (local) and at least one hosted provider (team account, key from env).
  - Unit test with a fake HTTP transport checks the anchor fields.

### DATA-02: Benign agent dataset v1
- **Status:** todo | **Owner:** A | **Week:** 4-5, 8 | **Depends:** DATA-01, DATA-04
- **Read first:** DATA_SPEC sections 6-7, DEPLOYMENT
- **What:** collect benign traffic for at least 3 frameworks x 2 providers (one is local Ollama) x 3 task types (coding, research, data analysis), at least 30 min each. Real providers need internet: use the Pi (real routing), or add a Docker "real" mode (lab network not internal, clients use `--gateway`, gateway masquerades to the internet). That Docker mode is untested; verify it and record the result in DECISIONS.md.
- **Acceptance:** `runs.csv` complete; per-run label QA passes (purity ≥ 0.95, unlabeled < 5%); dataset v1 tables are saved privately.

### DATA-03: Emulator realism review
- **Status:** todo | **Owner:** C | **Week:** 4 | **Depends:** SETUP-01
- **Read first:** EMULATION_AND_ETHICS, PRD section 1, the threat reports in REFERENCES
- **What:** compare each emulator's behaviour with its public report (polling interval, request sizes, destinations) and adjust parameters, documenting sources. If the team approves real-provider runs, write `lab/real_endpoints.py` behind the checklist (section 4) and keep the `*.test` guard as the default.
- **Acceptance:** a table in EMULATION_AND_ETHICS mapping each emulator parameter to a source; the single-feature sanity check (EVALUATION section 7) shows no single feature gives F1 ≈ 1.

### DATA-04: Collection runbook and run metadata
- **Status:** todo | **Owner:** A | **Week:** 3 | **Depends:** SETUP-01
- **What:** `scripts/collect.py` that starts a run, writes a `runs.csv` row (run_id, framework, provider, model, task, machine, clock offset) and runs extract + label + QA at the end, printing purity and unlabeled share.
- **Acceptance:** one command runs a full collection; QA fails loudly below the thresholds.

### DATA-05: Dataset release
- **Status:** todo | **Owner:** A | **Week:** 13 | **Depends:** DATA-02, EV-04
- **What:** package per DATA_SPEC section 6 with a dataset card; pseudonymise IPs; include split files for every protocol.
- **Acceptance:** a fresh clone can reproduce Table 1 from the released tables.

---

## Models

### ML-01: LightGBM baseline
- **Status:** todo | **Owner:** B | **Week:** 2 | **Depends:** SETUP-01
- **Read first:** ML_SPEC sections 2.1 and 5
- **What:** `models/lgbm.py` with the same bundle contract (API section 1.5) and `anchorgate train --model lgbm`.
- **Acceptance:** bundle works with `detect` and `serve` unchanged; unit test like `test_train_predict_roundtrip`.

### ML-02: Flow encoder
- **Status:** todo | **Owner:** B | **Week:** 3-4 | **Depends:** ML-01
- **Read first:** ML_SPEC section 2.2, DATA_SPEC section 4
- **What:** PyTorch 1D-CNN and GRU encoders over `first_sizes`/`first_iats`, with optional SNI-category pretraining. Training-only deps go in `requirements/train.txt`.
- **Acceptance:** encoder embeddings + logistic regression separate LLM / tool / other flows better than chance on held-out runs; saved weights; unit test on random tensors for shapes.

### ML-03: Session model (core)
- **Status:** todo | **Owner:** B | **Week:** 5-7 | **Depends:** ML-02, DATA-02
- **Read first:** ML_SPEC section 2.3, EVALUATION E1/E2
- **What:** BiGRU+attention and small-transformer variants over burst sequences + flow embeddings + timing-GMM features; choose by calibration macro-F1. Session sequence building goes in `features/sequences.py` (document the columns in DATA_SPEC).
- **Acceptance:** E1/E2 results with 3 seeds in `results/`; Gate 2 decision recorded in DECISIONS.md.

### ML-04: Timing GMM
- **Status:** todo | **Owner:** B | **Week:** 4 | **Depends:** DATA-02 (can start on mock data)
- **What:** fit the GMM on benign log gaps (BIC for K); add the log-likelihood features.
- **Acceptance:** features documented in DATA_SPEC; ablation with/without them reported in E1.

### ML-05: Open-set improvements
- **Status:** todo | **Owner:** B | **Week:** 8 | **Depends:** ML-03
- **What:** compare isolation forest, an autoencoder on embeddings, and Mahalanobis distance by unknown-detection AUROC in E4.
- **Acceptance:** chosen method in the bundle; E4 table reported.

### ML-06: ONNX export and Pi inference
- **Status:** todo | **Owner:** B | **Week:** 9 | **Depends:** ML-03
- **What:** export M2+M3 to ONNX; write a wrapper class with `predict_proba(session_df)` so the bundle contract holds; add `onnxruntime` to the gateway image only if it installs on arm64.
- **Acceptance:** ONNX and PyTorch outputs agree within 1e-4 on a test batch; `detect` runs on the Pi with the ONNX bundle.

### ML-07: Sparse C2 handling
- **Status:** todo | **Owner:** B | **Week:** 11 | **Depends:** ML-03
- **What:** multi-window aggregation (e.g. 10-minute rolling features per client) for low-rate class A.
- **Acceptance:** class A recall reported for polling intervals of 30 s, 5 min and 30 min.

### ML-08: Adversarial training
- **Status:** todo | **Owner:** B | **Week:** 10 | **Depends:** EV-03 steps 1-3
- **Acceptance:** E3 table before and after; step 4 stays unseen.

### ML-09: Class-conditional conformal (stretch)
- **Status:** todo | **Owner:** B | **Depends:** ML-03
- **Acceptance:** per-class coverage reported next to marginal coverage.

---

## Evaluation

### EV-01: RITA baseline
- **Status:** todo | **Owner:** C | **Week:** 3 | **Depends:** SETUP-01
- **What:** run Zeek on the pcaps, then RITA on the Zeek logs; map RITA beacon scores to sessions (client IP + window); script it in `scripts/eval/rita.sh`.
- **Acceptance:** RITA binary F1 on E1 in `results/rita.json`; method documented in EVALUATION.

### EV-02: Evaluation harness
- **Status:** todo | **Owner:** C | **Week:** 2 | **Depends:** SETUP-01
- **What:** `scripts/eval/run.py --protocol E1 --model <name> --seeds 0 1 2` writes `results/<protocol>-<model>.json` with all EVALUATION section 3 metrics and the confusion matrix; includes the sanity checks in section 7.
- **Acceptance:** works with the GBM baseline and LightGBM; shuffled-label control included.

### EV-03: Adversarial ladder
- **Status:** todo | **Owner:** C | **Week:** 4-9 | **Depends:** DATA-03, ML-01
- **Read first:** EVALUATION section 2.1, EMULATION_AND_ETHICS
- **What:** emulator variants for steps 1-3 (`--evasion timing|structure|chaff`), then step 4 (learned evader with a byte/delay budget against a frozen model).
- **Acceptance:** E3 table with attacker cost; all variants still pass the safety guard.

### EV-04: Generalisation protocols
- **Status:** todo | **Owner:** C | **Week:** 8 | **Depends:** DATA-02, EV-02
- **What:** leave-one-framework-out, leave-one-provider-out, local vs. hosted, and drift (re-collect 2+ weeks later).
- **Acceptance:** E4/E6 tables with unknown AUROC.

### EV-05: AgentPrint-style baseline (stretch)
- **Status:** todo | **Owner:** C | **Depends:** EV-02
- **Acceptance:** reproduce their feature set as closely as the paper allows and report it as a baseline, noting differences.

### EV-06: Pi performance
- **Status:** todo | **Owner:** C | **Week:** 11 | **Depends:** OPS-01, ML-06
- **Acceptance:** E7 table (latency per window vs. number of clients, CPU, RAM, disk/hour).

---

## Ops

### OPS-01: Pi bring-up
- **Status:** todo | **Owner:** A | **Week:** 6-7 | **Depends:** SETUP-01
- **What:** follow DEPLOYMENT Phase 2 on the real Pi; fix the doc wherever reality differs.
- **Acceptance:** laptops get IPs from the hotspot, traffic is captured on `wlan0`, the API serves alerts from a laptop-trained model.

### OPS-02: Pcap retention
- **Status:** todo | **Owner:** A | **Week:** 9
- **What:** delete processed pcaps older than `ANCHORGATE_RETENTION_DAYS` (default 7) in the API watcher; never delete unprocessed files.
- **Acceptance:** unit test with fake files and mtimes.

### OPS-03: API token auth
- **Status:** todo | **Owner:** A | **Week:** 9
- **What:** bearer token from `ANCHORGATE_API_TOKEN`; `/health` stays open.
- **Acceptance:** tests for 401/200; API.md updated.

### OPS-04: Dashboard (could)
- **Status:** todo | **Owner:** A | **Week:** 11
- **What:** a single static page served by the API showing status, recent alerts and per-client decisions.

### OPS-05: CI
- **Status:** todo | **Owner:** A | **Week:** 11
- **What:** GitHub Actions: `pip install -e ".[dev]"` and `pytest` on push.

---

## Writing

### DOC-01: Paper
- **Status:** todo | **Owner:** all | **Week:** 11-14
- **What:** introduction, related work (REFERENCES), threat model, dataset, method, evaluation (tables from `results/`), limitations, ethics.
- **Acceptance:** every number traces to a file in `results/`.
