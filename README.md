# AnchorGate

![Status: research prototype](https://img.shields.io/badge/status-research%20prototype-orange)
![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white)
![scikit-learn](https://img.shields.io/badge/scikit--learn-F7931E?logo=scikitlearn&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-009688?logo=fastapi&logoColor=white)
![Docker lab](https://img.shields.io/badge/lab-Docker%20Compose-2496ED?logo=docker&logoColor=white)

**A network sensor that looks for malware hiding in AI traffic (LLM APIs and tool servers) using packet sizes, directions and timing, without decrypting anything.**

![AnchorGate dashboard in replay mode: 37 sessions from one laptop, 2 open incidents, 4 undecided sessions, and a bar chart of verdicts over 13 minutes](docs/images/dashboard-overview.png)

*Replay of recorded lab traffic from one laptop, scored by the LightGBM demo model and not by the evaluation model behind the main results. The recording has one short run of each attack emulator: B and C raised alerts, and A came back `undecided`. Addresses and device names were replaced.*

## Why

LLM APIs are trusted destinations on most networks, so firewalls let the traffic through. Attackers have started to use that. AnchorGate studies three patterns, each reproduced by a harmless lab emulator:

| Class | Pattern | Modelled on |
|---|---|---|
| **A** | Command-and-control through an LLM API | SesameOp (Microsoft, November 2025) |
| **B** | Malware that asks an LLM what to do next | PROMPTSTEAL / LameHug (CERT-UA, July 2025) |
| **C** | Covert channel inside AI agent traffic | Janjusevic et al., arXiv 2511.15998 |

Everything else is `benign`, including real coding agents such as OpenCode, Codex CLI and Claude Code.

## What it does

- **Captures metadata.** It runs as a Windows host sensor or as a gateway for several devices on one local network. A sanitizer strips hosted network captures down to headers and the TLS ClientHello, and `verify-no-payload` checks the result. Raw files exist only until the sanitizer has processed them.
- **Attributes traffic to programs.** Process logs and device loggers group packets into 60-second sessions, one per program and device.
- **Classifies each session, or declines to.** The answer is `benign`, `A`, `B`, `C`, `undecided` (not confident enough) or `unknown` (unlike the training data).
- **Explains the decision.** A FastAPI service and dashboard show alerts, device activity and a packet timeline, plus feature contributions for the LightGBM demo model.

AnchorGate only raises alerts. It does not block traffic.

In the same replay, this is the class C alert opened to show its explanation, with the class B alert further down the list:

![Session list with one class C session expanded: class probabilities, top three reasons and a packet timeline](docs/images/dashboard-sessions.png)

This is the class A session. The model leaned towards A (0.67) but was not confident enough to raise an alert:

![Class A emulator session with probabilities 0.67 for A and 0.33 for C, an empty conformal set and the verdict undecided](docs/images/dashboard-undecided.png)

## How it works

```mermaid
flowchart LR
    T["Traffic from<br/>AI programs"] --> CAP["Capture and<br/>sanitize"]
    P["Process logs and<br/>device loggers"] --> S
    CAP --> S["60-second sessions<br/>23 features"]
    S --> O{"Outlier check<br/>(isolation forest)"}
    O -- "unusual" --> U["unknown"]
    O -- "normal" --> M["Boosted trees and<br/>conformal set"]
    M -- "exactly one class" --> D["benign, A, B or C"]
    M -- "otherwise" --> N["undecided"]
    U --> UI["API and dashboard"]
    D --> UI
    N --> UI
    L["Lab anchor logs"] -. "training labels only" .-> M
```

The name comes from the training method. In the lab, every emulator writes an *anchor* log of what it did and when, and those logs label the traffic. Live decisions never read them.

## Results

All numbers come from local lab traffic: 450 test sessions, taken from the later part of each collection period to limit leakage between neighbouring windows. Benign programs built to look like attacks are scored separately and are not in this table; see [Limitations](#limitations).

| Question | Result |
|---|---|
| How good are the final decisions? | **Macro-F1 0.880**, 95% interval 0.828 to 0.924. `undecided` and `unknown` count as misses |
| How does that split by class? | F1: benign 0.968, A 0.870, **B 0.711**, C 0.972 |
| How often is a benign session called an attack? | 0.4% (1 of 275) |
| How often does it decline to answer? | 10.7% `undecided`, 2.2% `unknown` |
| Do the 23 features beat a simple baseline? | Only slightly: top-label macro-F1 **0.904** against **0.888** for five flow statistics |
| What if server names are hidden? | Macro-F1 0.877 without the two features that use them |

Top-label scores ignore `undecided` and `unknown`, so 0.904 and 0.880 are not comparable. Sources: [P4 evaluation](results/p4/RESULTS.md) and the [later checks on the same data](results/p6/RESULTS.md).

**The demo runs a different model.** The scores above belong to a HistGradientBoosting evaluation model. The dashboard demo uses a LightGBM model that also trained on the benign look-alikes and a small set of hosted sessions. It scores macro-F1 0.870 on the same 450 sessions. See the [Stage I notes](results/stage-i/NOTES.md).

## Limitations

- **The attacks are emulations.** A, B and C are simplified lab programs, not real malware. These results do not show how well AnchorGate would catch a real attacker.
- **Benign look-alikes fool the evaluation model.** It called all 17 sessions of one periodic health-check program class A. Training on some look-alikes reduced this but did not remove every error.
- **Hosted AI tools mostly get no verdict.** On real Codex sessions the evaluation model answered `undecided` 91.7% of the time, and on Claude sessions 39.4%, with another 28.7% `unknown`. The demo model was adjusted for this, but its hosted test set has only 15 sessions.
- **Class B is weak.** The model decided 27 of 47 test sessions correctly and left the other 20 `undecided`. Most uploads are missing from B sessions because the pipeline could not link those connections to a program.
- **Possible lab artefact.** Near-empty windows occur only for emulators in this dataset, so a model could learn that shortcut.
- **Not tested yet.** The repository has no results for deliberate evasion, a RITA comparison, neural models or a Raspberry Pi deployment.

## Quick start

### Docker lab

This is the quickest way to see the whole pipeline. It needs Docker with Compose v2, but no API keys or trained model, because every AI service is mocked. On Windows, clone and run it inside WSL2.

```bash
git clone https://github.com/nullpointerx0/AnchorGate.git
cd AnchorGate
bash scripts/docker_smoke.sh 6
```

The script generates six minutes of traffic, builds sessions, trains a small model and starts the API. Open the dashboard at <http://localhost:8080>. Each run first deletes the previous lab captures, tables and models under `data/`. The numbers it prints come from mock traffic and are not research results.

```bash
docker compose --profile detect down   # stop everything
```

The API has no authentication. Run it only on a machine and network you trust.

### Unit tests

With Python 3.10 or later, in PowerShell:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
.\.venv\Scripts\python.exe -m pytest -q
```

### Live demo on Windows

The multi-device demo also needs Npcap, Wireshark, Ollama and the demo model. Captures and trained models are not in this repository. Follow the [demo guide](docs/DEMO.md), [gateway run sheet](docs/RUNSHEET_GATEWAY.md) and [device setup](docs/DEVICE_SETUP.md). The [break-glass guide](docs/BREAK_GLASS.md) covers replaying a recording offline.

## Project layout

```
src/anchorgate/
  winpcap.py       sanitizer and no-payload checks
  capture.py       Linux packet capture for the gateway
  features/        packets to flows to session features
  proclog.py       which program owns each connection
  labeling.py      anchor logs to training labels
  models/          classifier, outlier check and conformal sets
  detect.py        captures to decisions and alerts
  api.py           REST API and dashboard server
  static/          dashboard page
  lab/             mock services, benign clients and emulators
scripts/           smoke tests, evaluation and demo scripts
scripts/win/       Windows capture and demo control
results/           recorded metrics and reports
tests/             unit tests
docs/              design, evaluation and run sheets
```

## Documentation

| Start here | |
|---|---|
| [Architecture](docs/ARCHITECTURE.md) | Components, data flow and configuration |
| [Data spec](docs/DATA_SPEC.md) | Every file, table and feature |
| [Evaluation plan](docs/EVALUATION.md) | Protocols, metrics and current results |
| [Design decisions](docs/DECISIONS.md) | What was chosen and why |
| [API and CLI](docs/API.md) | Commands and REST endpoints |

The [documentation index](docs/README.md) lists the rest. Some planning documents describe goals that are not built yet.

## Ethics and safety

- The emulators use synthetic data and never execute what a model returns.
- Attack emulators refuse to run against real AI providers. They accept only test hosts, the local machine or a chosen gateway on the same local network.
- Capture only traffic from people who have agreed to it. AnchorGate does no TLS interception.
- Captures, keys and trained models stay out of Git.

The full rules are in [EMULATION_AND_ETHICS.md](docs/EMULATION_AND_ETHICS.md).

## Credits

AnchorGate is a three-student course project for AI and Machine Learning Experiential Learning at RV College of Engineering, Bengaluru. This repository is maintained by [Pranav V](https://github.com/nullpointerx0).
