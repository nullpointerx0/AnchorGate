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

## 1b. Demo and current work

- The goal for the 5 January 2027 review is the one-laptop Docker demo designed in `docs/DOCKER_DEMO.md`. Its client containers sit behind a gateway container and use Ollama on Windows. Solo and three-laptop modes are fallbacks.
- Solo mode uses a Windows host sensor and groups sessions by client process. In three-laptop mode, remote devices use a device logger to report connection and process metadata to the Windows sensor.
- The user assigns work through the orchestrator. See `.ai/board.md`, `.ai/handoff.md` and the git-ignored `.ai/log/<task-id>.md` in the main checkout. `docs/WEEK_PLAN.md` and `prompts/` are historical.
- Training uses the shared local Ollama endpoint. Hosted-provider traffic is test-only. External datasets are benign-only and must go through our pipeline.

## 2. Repo map

```
src/anchorgate/
  capture.py, netsetup.py     Linux capture; container gateway NAT and routes
  winpcap.py                  sanitizer and verify-no-payload
  features/                   tls.py (SNI), flows.py (pcap -> packets -> flows), sessions.py (FEATURE_COLUMNS)
  proclog.py, device_logger.py  which program owns a connection: on the gateway, on a remote device
  host.py, legacy_attribution.py, tcp_observation.py, linux_tcp.py  joining those records to flows
  labeling.py, anchor_match.py, run_windows.py  training labels from anchors and emulator run times
  models/                     baseline.py (model bundle), conformal.py
  detect.py, store.py, api.py, dashboard_data.py, static/  live detection, SQLite, REST API, dashboard
  rebuild.py, breakglass.py, collections.py  rescoring, replay packages, evaluation-only recordings
  cli.py                      all commands (spec: docs/API.md)
  lab/                        clients.py (benign agent, emulators, guard), sink.py, netbird.py, mock_llm.py, certs.py
scripts/win/                  solo (demo-solo.ps1), three laptops (demo-start.ps1), Test 2, firewall, explainer
scripts/demo-device.sh        Linux or macOS demo device
docker-compose.yml, docker-compose.pi.yml  older mock lab; Raspberry Pi deployment
docs/                         start at docs/README.md; demo: DEMO.md, DOCKER_DEMO.md, TEST2.md
explainer/                    separate offline explainer page
tests/                        pytest; no network, root or Docker needed
```

## 3. Commands

The package requires Python 3.10+. The Windows demo environment and the Docker demo design use Python 3.13.17. Activate the assigned environment and set `PYTHONPATH` to this worktree's `src` before running:

```text
python -m anchorgate.cli --help
python -m pytest -q
```

On Windows, run `.\scripts\win\demo-solo.ps1` for solo mode. Follow the runbook for three-laptop mode and Test 2. The legacy smoke scripts are `scripts/local_smoke.py` (Linux, requires root) and `scripts/docker_smoke.sh` (requires Docker). Follow the approval rules in `AGENTS.md` before running commands that need restricted actions.

## 4. How to pick up work

1. Read the assignment, its required docs and the shared handoff. Read the task log and branch diff before resuming another agent's work.
2. Work in your own worktree and branch. Meet the acceptance criteria and update the affected docs. Keep changes focused on the assigned task.
3. Append each step, commands, results and next action to the assigned log in the main checkout. Keep secrets, tokens, prompts and model replies out of logs.
4. Commit each step locally. Use `WIP:` while tests fail. Never push. Only the orchestrator edits the board and merges.
5. Report files changed, test output, commit and outstanding checks.

## 5. Hard safety rules (never break these)

These come from `docs/EMULATION_AND_ETHICS.md`. If a task seems to need breaking one, stop and ask a human.

- **No real malware.** Never download, write or run real malware, exploits or droppers.
- **Emulators never execute anything.** Received "commands" are logged and discarded.
- **Restrict emulator targets.** `Lab._guard` allows `*.test`, `localhost`, `127.0.0.1`, `::1` or the single explicit gateway accepted by `validate_demo_target`. The demo target is literal IPv4. It may be loopback (`127.0.0.1`) or an RFC1918 address on a directly connected, active non-VPN subnet, excluding the network and broadcast addresses.
- **NetBird is opt-in for the consenting Test 2 pair.** The gateway must be the single team-owned IPv4 in `100.64.0.0/10` named by `ANCHORGATE_NETBIRD_GATEWAY`, use the active NetBird route, appear in the local peer list and differ from the device's own addresses. Demo gateway requests go to Ollama and the inert sink with proxies and MCP disabled. NetBird also forbids bind and resolve overrides. Do not weaken the guard or its refusal test.
- **Real-provider emulation requires separate reviewed code and explicit human approval.** Follow the team account, spending limit, provider terms, rate limit, inert content and signed ethics checklist in `docs/EMULATION_AND_ETHICS.md` section 2.2. Only the benign lab role may opt into real hosts today, with `ANCHORGATE_ALLOW_REAL_ENDPOINTS=1`.
- **Capture only consenting traffic in the lab.** Use the Pi hotspot, isolated Docker lab or consenting Windows demo devices. Opted-in Test 2 capture is limited to TCP 11434/18080 headers for the defined pair and is excluded from training.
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
- [ ] The task log records results and the orchestrator updates `.ai/board.md`.

## 8. Things that are easy to get wrong

- **Split by time, never at random.** Neighbouring windows are near-duplicates, so a random split leaks. Use `chrono_split` or the leave-one-out protocols in `docs/EVALUATION.md`.
- **Never use anchors at detection time.** Anchors are for training labels and evaluation only.
- **The session window must match** between training and detection. The bundle stores `window_s`, and `Detector` reads it.
- **Mock-traffic numbers are not results.** The smoke tests prove the pipeline runs; research claims need real agents (task DATA-02 onward).
- **SNI can be missing** (ECH, or a connection that started before capture). Code must handle `sni == ""`.
- **The Docker lab uses DNAT, the Pi uses real routing.** See `docs/DECISIONS.md` ADR-006.
