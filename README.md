# AnchorGate

**Detecting malicious use of AI channels in encrypted traffic.**

AnchorGate is a Raspberry Pi gateway that watches traffic to LLM APIs and MCP tool servers and flags malware hiding there: C2 through LLM APIs (class A), malware that queries LLMs for commands (class B), and covert channels inside agent traffic (class C). It uses only encrypted-traffic metadata (sizes, directions, timing, SNI), never content.

Key idea: **learn from anchors, deploy without them.** In the lab, every client logs exactly what it did (anchors), which labels the traffic for training. On a real network, the model decides from metadata alone, and says `undecided` or `unknown` instead of guessing.

> Status: starter code. The pipeline runs end to end on mock traffic, in Docker and natively. Real agent frameworks, deep models and the evaluation are planned in [docs/TASKS.md](docs/TASKS.md). Numbers from mock traffic are pipeline checks, not results.

## Quick start (Docker)

```bash
./scripts/docker_smoke.sh 6     # 6 min of lab traffic -> extract -> label -> train -> REST API
curl "localhost:8080/api/v1/alerts?limit=5"
docker compose --profile detect down
```

Step-by-step commands and the Raspberry Pi setup are in [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).

## Quick start (native, Linux)

```bash
pip install -e ".[dev]"
python -m pytest -q
sudo python3 scripts/local_smoke.py --minutes 3
```

## What is in the box

```
lab clients (benign agents, emulators A/B/C) ──TLS──► gateway (capture) ──► mock AI services
        └─ anchor logs ─┐                    │
                        ▼                    ▼
                    labeling ◄──── session features ──► model (GBM + conformal + open-set) ──► alerts ──► REST API
```

| Piece | Where |
|---|---|
| Capture (raw sockets, rotating pcaps) | `src/anchorgate/capture.py` |
| SNI + flow + session features | `src/anchorgate/features/` |
| Anchor labeling | `src/anchorgate/labeling.py` |
| Baseline model, conformal, open-set | `src/anchorgate/models/` |
| Detection, SQLite, REST API | `detect.py`, `store.py`, `api.py` |
| Mock LLM/MCP services, lab clients | `src/anchorgate/lab/` |
| Docker lab / Pi deployment | `docker-compose.yml` / `docker-compose.pi.yml` |

## Docs

Start at [docs/README.md](docs/README.md). AI coding agents: read [CLAUDE.md](CLAUDE.md) first.

## Safety

Emulators never execute anything and only talk to reserved `*.test` hosts (enforced in code and tested). No real malware, no decryption, lab traffic only. See [docs/EMULATION_AND_ETHICS.md](docs/EMULATION_AND_ETHICS.md).
