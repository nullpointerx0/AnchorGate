# Testing

## 1. Test levels

| Level | Command | Needs | What it proves | When |
|---|---|---|---|---|
| Unit | `python -m pytest -q` | Python only | Parsers, features, labeling, models, API, safety guard | Every commit |
| Native smoke | `sudo python3 scripts/local_smoke.py --minutes 3` | Linux, root | Capture -> extract -> label -> train -> detect on loopback | Before merging pipeline changes |
| Docker smoke | `./scripts/docker_smoke.sh 6` | Docker | The full lab topology (gateway NAT/DNAT, 5 clients, API) | Before each milestone; before a Pi deploy |
| Pi acceptance | DEPLOYMENT.md section 2.6-2.7 | Pi + laptops | Real capture on Wi-Fi, model loading, latency | Milestone M5 |
| Evaluation | `scripts/eval/*` (tasks EV-*) | Real dataset | Research results (EVALUATION.md) | Weeks 5-13 |

## 2. Current unit tests

| File | Tests |
|---|---|
| `tests/test_features.py` | SNI from a real ClientHello; garbage rejected; AI-domain matching; flow directions/counts/SNI; session windowing, burst counts, gap stats, no NaN; epoch-aligned pcap rotation |
| `tests/test_models_and_labels.py` | Conformal coverage on synthetic data (0.87-0.95 at alpha 0.1); anchor majority labeling and unlabeled sessions; train/save/load/predict round trip and `window_s` stored; far-out inputs give `unknown`; train refuses a single class |
| `tests/test_api_and_safety.py` | All REST endpoints, 404/503 paths; emulators refuse real hosts; benign agent needs explicit opt-in |

Helpers in `tests/conftest.py` build synthetic pcaps (`synthetic_session`) and real ClientHellos (`client_hello`) without network or root.

## 3. Rules for new tests

- Every bug fix gets a regression test.
- Every new feature column gets a test with a hand-computable expected value.
- No network, root, Docker or wall-clock sleeps in unit tests.
- Keep the whole suite under 30 s.

## 4. Smoke test acceptance (Docker and native)

A smoke run passes when:

1. At least one `.pcap` is produced and no `.part` file remains after stop.
2. Every actor's anchor file is non-empty.
3. `label` reports all 4 classes and less than 10% unlabeled sessions.
4. `train` finishes and writes a bundle and `metrics.json`.
5. The API `/status` shows `model_loaded: true` and `pcaps_processed` equal to the number of pcaps.

Smoke metrics (F1 etc.) are not acceptance criteria: mock traffic is too easy and too small to mean anything.

## 5. Pre-release checklist (each milestone)

- [ ] Unit tests pass on Linux and in the Docker image.
- [ ] Docker smoke passes from a clean clone.
- [ ] `docs/TASKS.md` statuses are updated.
- [ ] No secrets, pcaps or models are in `git status`.
- [ ] Metrics reported in slides or paper come from `results/*.json`, not from smoke runs.
