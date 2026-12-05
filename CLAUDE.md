# CLAUDE.md: instructions for AI coding agents working on AnchorGate

Read this file fully before changing anything. `AGENTS.md` points here, so it applies to every agent (Claude Code, Codex, etc.).

## 1. What this project is

AnchorGate is a Raspberry Pi network gateway that detects **malicious use of AI channels** (LLM APIs and MCP tool servers) using only **encrypted traffic metadata**: packet sizes, directions, timing, and the TLS SNI. It never decrypts traffic.

There are three threat classes plus benign traffic:

| Label | Meaning | Real-world example |
|---|---|---|
| `benign` | Real AI agents and normal LLM use | Coding or research agents |
| `A` | Command-and-control (C2) hidden in a legitimate LLM API | SesameOp (Microsoft, Nov 2025) |
| `B` | Malware that queries an LLM for commands | PROMPTSTEAL / LameHug (CERT-UA, July 2025) |
| `C` | Covert channel hidden inside agent/MCP traffic | Janjusevic et al., arXiv 2511.15998 |

**Core idea, "learn from anchors, deploy without them":** in the lab every client writes an anchor log (exactly what it did and when). Anchors label the traffic for training. At deploy time there are no anchors; the model decides from metadata alone and may answer `undecided` (conformal abstention) or `unknown` (open-set).

Full context: `docs/PRD.md` and `docs/ARCHITECTURE.md`.

## 1b. This week (5-11 Dec 2026): read docs/WEEK_PLAN.md

- Mode: **Windows host sensor on one laptop**, not a gateway. Sessions are grouped by client process.
- Work comes from `prompts/NN_*.md`, one prompt at a time. Do exactly what the prompt asks; do not start the next prompt.
- Training uses the shared local endpoint (Ollama, 127.0.0.1:11434). Hosted-provider traffic is test-only.
- External datasets are benign-only and must go through our own pipeline.
- Finish every task with a report: files changed, `pytest` output, the outputs the prompt asks for, and anything you could not do.

## 2. Repo map

```
src/anchorgate/
  capture.py            raw AF_PACKET capture -> rotating pcaps
  netsetup.py           Docker-lab gateway NAT/DNAT + client routes (pyroute2)
  features/tls.py       ClientHello SNI parser
  features/flows.py     pcap -> packet table -> flow table
  features/sessions.py  packets -> session feature table (FEATURE_COLUMNS)
  labeling.py           anchors -> session/flow labels
  models/baseline.py    starter model bundle (GBM + conformal + isolation forest)
  models/conformal.py   split conformal prediction
  detect.py             deploy-time pipeline: pcap -> predictions -> alerts
  store.py              SQLite (sessions, alerts, processed files)
  api.py                FastAPI REST API
  cli.py                `anchorgate` command
  lab/mock_llm.py       mock LLM / MCP / upload services (TLS)
  lab/clients.py        benign agent + emulators A/B/C (write anchors)
  lab/certs.py          throwaway lab CA
tests/                  pytest, no network or root needed
scripts/                local_smoke.py (native), docker_smoke.sh (Docker)
docker-compose.yml      local lab (gateway + mock services + 5 clients)
docker-compose.pi.yml   Raspberry Pi deployment
docs/                   all specs; start at docs/README.md
```

## 3. Commands

```bash
pip install -e ".[dev]"                     # dev install (Python 3.10+)
python -m pytest -q                         # unit tests, must pass before every commit
sudo python3 scripts/local_smoke.py --minutes 3   # native end-to-end test (Linux, root)
./scripts/docker_smoke.sh 6                 # Docker end-to-end test
anchorgate --help                           # all CLI commands (spec: docs/API.md)
```

## 4. How to pick up work

1. Open `docs/TASKS.md`. Pick the lowest-numbered task whose status is `todo` and whose dependencies are `done`, unless a human assigned you one.
2. Read the docs listed in that task's "Read first" field.
3. Implement, with tests. Meet every acceptance criterion.
4. Update the task status in `docs/TASKS.md`, and update any doc your change affects (see section 7).
5. Keep each change focused on one task. Do not refactor unrelated code.

## 5. Hard safety rules (never break these)

These come from `docs/EMULATION_AND_ETHICS.md`. If a task seems to need breaking one, stop and ask a human.

- **No real malware.** Never download, write or run real malware, exploits or droppers.
- **Emulators never execute anything.** Received "commands" are logged and discarded.
- **Emulators only talk to reserved test hosts** (`*.test`, `localhost`) or the team's own accounts, after the ethics checklist is signed. The guard in `lab/clients.py` (`Lab._guard`) enforces the first part; do not weaken it.
- **No traffic capture of people who have not agreed.** Capture only on the lab network: the Pi hotspot or the Docker lab.
- **No secrets in the repo.** API keys come from environment variables or a git-ignored `.env`. Never print or log them.
- **No decryption.** Do not add TLS interception or MITM. The whole point is metadata-only detection.
- **Never commit pcaps, anchors or models** (`data/` is git-ignored).

## 6. Coding conventions

- Python 3.10+, type hints on public functions, `from __future__ import annotations`.
- Tabular data moves as pandas DataFrames with the column names in `docs/DATA_SPEC.md`. Records that cross a process boundary use the pydantic models in `schemas.py`.
- Configuration goes in `config.py` with an environment-variable override and a default.
- Keep the gateway path (capture, features, detect, api) light enough for a Raspberry Pi 4/5: no torch on the Pi; export deep models to ONNX (see ML-06).
- Tests must not need network, root or Docker. Use `tests/conftest.py` helpers to build synthetic pcaps.
- Logs go to stdout and are prefixed with `[component]`.
- Write honest output: never print or report a metric that was not computed from data.

## 7. Keep docs in sync (definition of done)

A task is done only when all of these hold:

- [ ] `python -m pytest -q` passes.
- [ ] New or changed CLI flags are in `docs/API.md` (CLI).
- [ ] New or changed REST endpoints are in `docs/API.md` (REST) and `schemas.py`.
- [ ] New or changed columns or features are in `docs/DATA_SPEC.md`.
- [ ] New or changed models or metrics are in `docs/ML_SPEC.md` / `docs/EVALUATION.md`.
- [ ] Significant design choices are recorded in `docs/DECISIONS.md`.
- [ ] The task's status is updated in `docs/TASKS.md`.

## 8. Things that are easy to get wrong

- **Split by time, never at random.** Neighbouring windows are near-duplicates, so a random split leaks. Use `chrono_split` or the leave-one-out protocols in `docs/EVALUATION.md`.
- **Never use anchors at detection time.** Anchors are for training labels and evaluation only.
- **The session window must match** between training and detection. The bundle stores `window_s`, and `Detector` reads it.
- **Mock-traffic numbers are not results.** The smoke tests prove the pipeline runs; research claims need real agents (task DATA-02 onward).
- **SNI can be missing** (ECH, or a connection that started before capture). Code must handle `sni == ""`.
- **The Docker lab uses DNAT, the Pi uses real routing.** See `docs/DECISIONS.md` ADR-006.
