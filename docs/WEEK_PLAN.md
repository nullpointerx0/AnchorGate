# Week plan: 5 to 11 December 2026

Deadline: **Friday 11 December**. Deliverables: live demo, real metrics, IEEE paper draft, slides.

## How work flows

1. Claude (decision maker) writes each task as a prompt in `prompts/`.
2. Pranav pastes it into Codex. Codex implements it and runs the tests.
3. Pranav pastes Codex's report back to Claude (files changed, test output, command output).
4. Claude reviews, records decisions in `docs/DECISIONS.md`, and releases the next prompt.

Prompts marked **DRAFT** may change after review. Do not run a draft until Claude says it is final.

## Scope decisions for this week

| Decision | Reason |
|---|---|
| **Host-sensor mode on the LOQ (Windows)**, not a gateway | All agents share one IP and talk to Ollama over loopback; a gateway cannot see that |
| Sessions are grouped by **client process** (from the process log), features stay metadata-only | Lets us tell Codex, OpenCode and emulators apart on one machine |
| **Shared endpoint for training**: benign agents and emulators all use local Ollama (127.0.0.1:11434) | Only behaviour differs, so the model cannot learn "which server" |
| **Hosted traffic** (Claude Code, Codex on their accounts) is **test-only** | Emulators cannot target hosted providers (ethics), so training on it would leak the destination |
| External datasets add **benign only** | No public dataset has classes A/B/C |
| Pi gateway is a **stretch phase (P6)**, only after P5 | Time |
| Main model: gradient-boosted trees + isolation forest + conformal; GRU is a stretch | Time; the GRU is reported only if it beats the trees |

## Data design

| | Benign | Attacks (A/B/C) |
|---|---|---|
| **Train** (frozen at the end of P3) | LOQ days 1-2 (Codex/OpenCode via Ollama) + ANT subset + MaFLLM subset | LOQ emulators days 1-2 |
| **Test 1 main** | LOQ later days | LOQ emulators later days |
| **Test 2 real use** | Hosted Claude Code / Codex on the LOQ | none |
| **Test 3 other machines** | Teammates' laptops | Emulators on teammates' laptops |
| **Test 4 other datasets** | ANT agents/scenarios held out | none |
| **Test 5 stretch** | Pi / homelab | Emulators through the Pi |

Rules: every session carries a `source`; external pcaps go through our own pipeline; results are reported per source plus leave-one-source-out; source check reported; ANT "cybersecurity abuse" runs are evaluated separately, never labeled A/B/C.

## Roles

| Who | Owns |
|---|---|
| Pranav | LOQ setup, running Codex, data collection, live demo |
| Teammate 2 | Dataset downloads + licenses, training runs, evaluation tables and plots, sanity checks |
| Teammate 3 | IEEE paper, slides, emulator descriptions, ethics section, related work (incl. ANT) |

## Phases (move on when the exit check passes, not by date)

Work moves to the next phase only when the current phase's exit check passes. Dates are guardrails, not the plan: if a phase is still open at its guardrail, use its fallback.

| Phase | Goal | Codex prompts | People | Exit check | Guardrail / fallback |
|---|---|---|---|---|---|
| **P0 Setup** | Repo, venv, Wireshark + Npcap (loopback), Ollama model ready on the LOQ | none (manual, `prompts/README.md`) | Pranav | `pip install -e ".[dev]"` works; `dumpcap -D` lists the loopback adapter; `ollama list` shows a model | none |
| **P1 Sensor works** | Capture + process log + Ollama endpoint on Windows | 01 | Pranav | pytest passes on Windows; Ollama sessions extracted; proclog shows client process names | Sun noon: if still blocked, Claude decides a simpler capture path |
| **P2 Labeled lab data** | Emulators on Ollama; labels from process log; host-mode sessions; `source` column | 02, 03 | Pranav; T2 downloads datasets + checks licenses; T3 starts paper skeleton | **Gate 1:** a 20-min capture labels all 4 classes, tool names for benign, unlabeled < 10% | Sun night: fall back to Docker mock lab + real benign data, "preliminary" |
| **P3 Data and live system** | Collect real agent use + scheduled emulator runs on three laptops; import external data; live dashboard | 04, 05 | Everyone uses agents for real work; teammates run the sensor on their laptops | **Gate 2:** ≥ 150 training sessions per class; teammate-laptop data captured; external subsets imported; dashboard shows alerts. Then **training data is frozen** | Tue night: shorter windows, collect until Wed noon |
| **P4 Evaluation** | All five tests, baselines, sanity checks, plots; timing-mimic attacker; GRU if time | 06, 07 | T2 runs and checks results; T3 writes method + results | All results files exist; sanity checks pass (or failures explained); tables + plots generated | Wed night: drop GRU and extra tests, keep T1-T3 |
| **P5 Demo and write-up** | Model frozen; demo rehearsal; backup video; paper + slides final | fixes only | Everyone | Full dry run done; every number in paper/slides traces to `results/` | Thu night |
| **P6 Pi gateway (stretch)** | Pi captures hosted-AI traffic for the network | later | Pranav | Pi shows live sessions | Only after P5 exit |

**Rule:** do not start a phase's prompts before the previous exit check passes. Collection (P3) may start as soon as Gate 1 passes, even while dashboard work continues.

## Demo script (about 5 minutes)

1. Dashboard open, sensor running on the LOQ.
2. Start a real agent task (OpenCode on Ollama): sessions show `benign`.
3. Start emulator A: an alert appears within one window, with class and reason.
4. Slides: Test 1 table vs. baselines, Test 3 (other machines), Test 2 false alarms on real hosted use, one honest failure (timing mimic).
5. Backup: recorded video of steps 1-3.
