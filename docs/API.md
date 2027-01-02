# API specification

This document has three parts:

1. **Internal module interfaces:** how capture, features, labeling, models and detection pass data.
2. **CLI:** the `anchorgate` command.
3. **External REST API:** served by the gateway for analysts, dashboards and SIEMs.

Table columns referenced here are defined in [DATA_SPEC.md](DATA_SPEC.md).

---

## 1. Internal module interfaces

Rule: modules exchange **pandas DataFrames** for tables and **pydantic models** (`schemas.py`) for records that cross a process boundary. Keep these signatures stable; if you change one, update this file and the tests.

### 1.1 Capture: `anchorgate.capture`

```python
capture(iface: str, out_dir: str | Path, rotate_s: float = 60.0, duration_s: float | None = None) -> None
capture_demo(iface: str, out_dir: str | Path, duration_s: float | None = None) -> None
```
Captures every frame on `iface` until SIGTERM/SIGINT or `duration_s`. Writes `<iface>-<UTC stamp>-<ms>.pcap.part` and renames it to `.pcap` on rotation or stop. TLS handshake packets are kept up to 2048 bytes; other packets are truncated to 96 bytes. The original length is always recorded. On `lo`, duplicate outgoing copies are dropped.

`RotatingPcapWriter(out_dir, rotate_s, prefix)` with `.write(ts, frame, orig_len)`, `.close() -> Path | None` and `.flush()` is reusable for synthetic data.

`capture_demo` uses a kernel filter to retain only Ethernet, IPv4 and TCP headers on ports 11434 and 18080. It keeps the kernel timestamp and original frame length. It publishes complete `demo-ipv4_<time>.pcap` files at 60-second epoch boundaries, including during idle periods, and reports kernel drops on exit.

With `--claude-https`, `capture_claude` uses a separate kernel filter for the Claude demo peer and its two HTTPS gateway aliases. It applies the hosted Ethernet sanitizer in memory before writing `demo-claude_<time>.pcap`, retaining TCP headers and the allowed ClientHello prefix. Both streams use 60-second epoch boundaries and `verify-no-payload` reads both from one directory.

### 1.2 Network setup (Docker lab): `anchorgate.netsetup`

```python
setup_gateway(lab_ip: str, wan_ip: str, dnat_to: str | None = None, dnat_ports=(443,)) -> str  # returns lab iface name
setup_client(gateway_ip: str) -> None                                                         # default route via gateway
iface_for_ip(ip: str) -> str
```

### 1.3 Features: `anchorgate.features`

```python
tls.parse_sni(payload: bytes) -> str | None

flows.read_packets(pcap_path, tls_ports: list[int]) -> tuple[pd.DataFrame, dict[str, str]]  # (packets, sni_by_flow)
flows.attach_sni(packets, sni_by_flow) -> pd.DataFrame                                       # adds column "sni"
flows.load_pcaps(paths: list[Path], tls_ports) -> pd.DataFrame                               # many files, SNI shared across files
flows.build_flows(packets) -> pd.DataFrame                                                   # flow table

sessions.build_sessions(packets, settings: Settings | None = None, require_ai: bool = True) -> pd.DataFrame
sessions.FEATURE_COLUMNS: list[str]   # model input columns, in order
sessions.META_COLUMNS: list[str]
```

### 1.4 Labeling: `anchorgate.labeling`

```python
load_anchors(anchor_dir) -> pd.DataFrame                        # columns = schemas.Anchor fields
label_sessions(sessions, anchors, slack_s=1.0) -> pd.DataFrame  # adds label, n_anchors, label_purity
label_flows(flows, anchors, slack_s=1.0) -> pd.DataFrame        # adds label
```

### 1.5 Models: `anchorgate.models`

The **model bundle** is a dict saved with joblib. Any model, baseline or deep, must produce this structure so `detect.py` works unchanged:

| Key | Type | Meaning |
|---|---|---|
| `clf` | object with `predict_proba(X) -> ndarray[n, k]` | The classifier (deep models wrap an ONNX session, see ML-06) |
| `classes` | `list[str]` | Column order of `predict_proba` |
| `features` | `list[str]` | Input columns, in order |
| `qhat` | `float` | Conformal threshold |
| `alpha` | `float` | Target miscoverage |
| `window_s` | `float` | Session window used in training |
| `iforest`, `iforest_threshold` | object with `score_samples`, `float` | Open-set check |
| `version` | `str` | e.g. `baseline-0.1.0-<unix time>` |
| `trained_at` | `float` | Unix time |
| `metrics` | `dict` | Test metrics from training |

```python
baseline.train(labeled: pd.DataFrame, alpha=0.1, seed=0) -> tuple[dict, dict]  # (bundle, metrics)
baseline.predict(bundle, sessions) -> pd.DataFrame  # session_id, decision, top_label, probabilities, prediction_set, outlier_score
baseline.evaluate(bundle, test) -> dict
baseline.chrono_split(df, fracs=(0.6, 0.2, 0.2)) -> (train, calib, test)
baseline.beacon_heuristic(df, cv_threshold=0.25, min_requests=3) -> np.ndarray[bool]
baseline.save(bundle, path) / baseline.load(path)

conformal.calibrate(probs, y_idx, alpha) -> float
conformal.prediction_sets(probs, qhat) -> list[list[int]]
conformal.coverage(sets, y_idx) -> float
```

### 1.6 Detection and storage

```python
detect.Detector(model_path, store: Store, settings=None)
  .process_file(path) -> dict   # {"pcap_path", "sessions", "alerts", "decisions": {decision: count}}
  .process_new(pcap_dir) -> list[dict]   # every *.pcap not yet in processed_files
  .version -> str

store.Store(db_path)
  .upsert_session(rec) / .add_alert(rec, severity, reason) / .mark_processed(path, sessions)
  .alerts(since=None, decision=None, limit=100) / .alert(id) / .sessions(client_ip=None, limit=100) / .counts()
```

In process mode, `process_new` rebuilds sessions from the available captures when a new capture arrives. It replaces a superseded unknown-process session and removes its alert in one transaction when the rebuild covers the same client IP, window and endpoint. Single-file detection only upserts.

### 1.7 Lab clients: `anchorgate.lab.clients`

```python
Lab(role: "benign" | "A" | "B" | "C")
  .llm(messages, max_tokens, stream=True) -> str
  .tool(name, args) -> str
  .request(event, kind: "llm" | "mcp" | "upload", method, path, body=None, stream=False) -> bytes  # writes one anchor
run_benign(lab, profile="research" | "coding"), run_emulator_a(lab, poll_s=30), run_emulator_b(lab, cycle_s=90), run_emulator_c(lab)
```

Every request writes exactly one anchor line (`schemas.Anchor`). New lab programs must reuse `Lab.request` so anchoring and the safety guard stay in one place.

---

## 2. CLI

`anchorgate <command> [options]`. All paths below are examples.

| Command | Purpose | Key options |
|---|---|---|
| `capture` | Capture an interface to rotating pcaps (Linux, needs CAP_NET_RAW) | `--iface`, `--out-dir`, `--rotate 60`, `--duration`, `--header-only` or `--claude-https` (Docker demo, requires 60-second rotation) |
| `gateway` | Docker lab gateway: forwarding + NAT (+ DNAT), then capture | `--lab-ip`, `--wan-ip`, `--dnat-to`, `--out-dir`, `--rotate` |
| `sink` | Run inert loopback upload sink | `--port 18080` |
| `proclog` | Log named TCP connection owners | `--out data/proclog`, `--attribution legacy\|lifetime\|both`, optional fixed `--interval` in seconds |
| `device-logger` | Send this device's connection owners to a demo gateway | `--gateway`, `--api-port 8080`, `--anchors`, `--attribution`, `--interval 1`, `--poll-interval`, `--spool-dir` |
| `rebuild` | Score a recorded run under `legacy` and `lifetime` | `--model`, `--out`, `--proclog`, `--recording`, `--pcap`, `--anchors`, `--device-log`, `--gateway-id`, `--allow-missing-streams` |
| `sanitize` | Sanitize closed raw Wi-Fi pcaps | `--in`, `--out`, `--watch`, `--closed` (only after capture stops) |
| `verify-no-payload` | Verify loopback headers and network ClientHello-only retention; report failure types and examples | `--pcap-dir` |
| `extract` | pcaps -> session CSV (and optional flow CSV) | `--pcap` (repeatable) or `--pcap-dir`, `--out`, `--flows-out`, `--window`, `--proclog` |
| `label` | Join anchors to sessions (lab only) | `--sessions`, `--anchors`, `--out`, `--flows`, `--flows-out`, `--proclog`, `--source` |
| `train` | Train a baseline bundle | `--labeled`, `--model-out`, `--metrics-out`, `--alpha 0.1`, `--seed 0` |
| `detect` | pcaps -> predictions + alerts in SQLite | `--pcap`/`--pcap-dir`, `--model`, `--db` |
| `serve` | REST API + background detection on new pcaps | `--db`, `--model data/models/stage-i-hosted-candidate.joblib`, `--pcap-dir`, `--host 0.0.0.0`, `--port 8080`, `--no-watch`, `--only-new`, `--demo` |
| `mock-llm` | Mock LLM/MCP/upload services over TLS (lab only) | `--certs`, `--host`, `--port 443` |
| `lab-client` | Run a lab traffic generator (lab only) | `--role benign\|A\|B\|C`, `--profile research\|coding`, `--gateway`, `--run-seconds` |
| `certs` | Generate the lab CA + server cert | `--out` |

Example end-to-end run:

```bash
anchorgate extract --pcap-dir data/pcap --out data/sessions.csv --flows-out data/flows.csv --window 20
anchorgate label   --sessions data/sessions.csv --anchors data/anchors --out data/labeled.csv
anchorgate train   --labeled data/labeled.csv --model-out data/models/baseline.joblib --metrics-out data/metrics.json
anchorgate detect  --pcap-dir data/pcap --model data/models/baseline.joblib --db data/anchorgate.db
anchorgate serve   --db data/anchorgate.db --model data/models/baseline.joblib --pcap-dir data/pcap
```

### Docker overnight runner

`scripts/win/docker-overnight.ps1 start|dryrun|status|stop|check` wraps `scripts/docker_overnight.py`.

| Option | Purpose |
|---|---|
| `-DataRoot` / `--data-root` | Data directory containing `models/`. Defaults to the main checkout's `data/` directory. |
| `-HardEnd` / `--hard-end` | Deadline for `start` or `dryrun`, with an ISO 8601 UTC offset. |
| `-Seed` / `--seed` | Reproduce the cycle order and prompt or task selection. |
| `-Folder` / `--folder` | Finished recording to verify with `check`. Defaults to the most recent worker's folder. |
| `-Python` | Override the Windows virtual environment interpreter. |

`anchorgate.docker_recording.load_cycle(cycle_dir, runs=None, attribution="legacy", window_s=60.0)` returns a `Cycle` containing the archive path, its run rows, attributed packets and labelled sessions. `sessions_from_packets(cycle, packets, window_s=60.0)` rebuilds the same session columns after a packet-size edit. Sessions include `client`, `label`, `label_source`, `subtype`, `cycle`, `run_id` and the Boolean `full_window`. Unlabelled rows have empty `label` and `label_source`. A legacy replay mismatch issues a warning. Older standalone feasibility archives recover emulator intervals from the database and benign intervals from packet activity.

---

## 3. External REST API

- Base URL: `http://<gateway>:8080/api/v1`
- Format: JSON (SIEM export is newline-delimited JSON)
- Auth: none in the starter. Expose on the lab network only. Token auth is task OPS-03.
- Interactive docs: FastAPI serves `/docs` (Swagger UI) and `/openapi.json` automatically.
- Times are Unix seconds (float).

### 3.1 Endpoints

| Method | Path | Description |
|---|---|---|
| GET | `/health` | Liveness |
| GET | `/status` | Model and processing status |
| GET | `/alerts` | List alerts (newest first) |
| GET | `/alerts/{id}` | One alert |
| GET | `/alerts/export.jsonl` | Alerts as NDJSON for SIEM ingestion |
| GET | `/sessions` | Recent session predictions |
| POST | `/detect` | Run detection on one pcap inside the pcap directory (lab use) |

### 3.2 `GET /health`

```json
{"status": "ok", "version": "0.1.0"}
```

### 3.3 `GET /status`

Live serving uses SQLite WAL. A failed count query logs a warning and returns the last successful counts for this server. If there has been no successful read, the endpoint returns HTTP 503 until counts are available.

```json
{
  "model_loaded": true,
  "model_version": "baseline-0.1.0-1793950409",
  "pcap_dir": "/data/pcap",
  "pcaps_processed": 7,
  "last_processed_at": 1793950512.4,
  "sessions_total": 118,
  "alerts_total": 41
}
```

### 3.4 `GET /alerts`

Query parameters: `since` (Unix time, optional), `decision` (`A`, `B`, `C` or `unknown`, optional), `limit` (1 to 1000, default 100).

```json
[
  {
    "id": 12,
    "created_at": 1793950501.2,
    "session_id": "172.28.0.13@1793950440",
    "client_ip": "172.28.0.13",
    "window_start": 1793950440.0,
    "window_end": 1793950460.0,
    "decision": "A",
    "severity": "high",
    "reason": "class A (p=0.97, conformal set=['A'])",
    "model_version": "baseline-0.1.0-1793950409"
  }
]
```

Severity: `high` for `A`/`B`/`C`; `low` for `unknown`. `benign` and `undecided` do not create alerts; they appear in `/sessions`.

### 3.5 `GET /alerts/{id}`

Same object as one element of `/alerts`. `404` if not found.

### 3.6 `GET /alerts/export.jsonl`

Query: `since`, `limit` (default 1000). Response `text/plain`, one alert JSON object per line. Point a SIEM file/HTTP collector at this endpoint.

### 3.7 `GET /sessions`

Query: `client_ip` (optional), `limit` (default 100).

```json
[
  {
    "session_id": "172.28.0.11@1793950440",
    "client_ip": "172.28.0.11",
    "window_start": 1793950440.0,
    "window_end": 1793950460.0,
    "decision": "benign",
    "top_label": "benign",
    "probabilities": {"A": 0.01, "B": 0.0, "C": 0.02, "benign": 0.97},
    "prediction_set": ["benign"],
    "outlier_score": -0.41,
    "model_version": "baseline-0.1.0-1793950409",
    "pcap_file": "/data/pcap/eth0-20261106T074110-411.pcap"
  }
]
```

### 3.8 `POST /detect`

Request: `{"pcap_path": "/data/pcap/eth0-20261106T074110-411.pcap"}`

Response: `{"pcap_path": "...", "sessions": 9, "alerts": 4, "decisions": {"benign": 3, "A": 2, "C": 2, "undecided": 2}}`

Errors: `400` path outside the pcap directory; `404` file missing; `503` no model loaded.

### 3.9 Error format

FastAPI default: `{"detail": "<message>"}` with the HTTP status code.

### 3.10 Versioning

The path carries the major version (`/api/v1`). Adding fields is allowed; removing or renaming fields needs `/api/v2`.

#### Attribution

`ANCHORGATE_ATTRIBUTION` chooses how a flow gets its program. It applies to the two loggers, `extract`, `detect`, `serve`, `proclog-coverage` and break-glass; `--attribution` on a logger overrides it. Each command that records or joins prints the mode in use.

| Value | Loggers record | Join |
|---|---|---|
| `legacy` (default) | `proclog` samples psutil every 0.25 s; `device-logger` samples and posts every 1 s; records have no `seen_until` | the join of commit `5b45eed`, which trained and demonstrated the model |
| `lifetime` | the TCP lifetime records of Stage M1, described below | exact overlap, then one owner within two seconds |
| `both` | both of the above in one process, each record tagged `observer` | the live detector uses `legacy`; `rebuild` scores both |

In `both` mode `--interval` sets the lifetime logger's fixed sleep for `proclog` (the legacy sampler keeps 0.25 s), and the legacy sampling and posting period for `device-logger`. The device logger also appends every record and clock offset to `data/device-log/<device>-<time>-<pid>.jsonl` (`--spool-dir <folder>` changes the folder), so a failed or unsent post loses nothing. Launchers pass no `--attribution`: set the variable in the shell before running them.

#### `anchorgate rebuild`

`anchorgate rebuild --model <bundle> --out <new folder> --proclog data/proclog --recording <demo.sqlite> [--device-log <files or folders>] [--anchors <folders>]` rebuilds one recorded run once per attribution. The captures default to those the recording processed. The recording is opened read-only and must have been stopped with `demo-stop`. The command writes `legacy.sqlite` and `lifetime.sqlite` (both open with `serve --replay`), one session CSV each, `comparison.csv` and `summary.md`. Anchors only name the role in those tables. It fails unless `--allow-missing-streams` is given when a sampler recorded nothing within 5 s of the captured packets: for the process log, for any registered device that sent traffic or has records, and for any other machine that used gateway ports 11434 or 18080 or a configured HTTPS alias. The check shows whether a sampler ran during the capture interval. Run it with the recording's `ANCHORGATE_*` settings. For a Docker Claude archive, set `ANCHORGATE_EXTRA_DEVICE_GATEWAYS` to the comma-separated `extra_device_gateways` in `run.json` and pass the archived PCAP paths with `--pcap`. Docker has an empty host process log, so use `--allow-missing-streams` and check the reported device coverage. The same operation is `anchorgate.rebuild.rebuild_both_attributions`.

#### Logger timing

With `lifetime` or `both`, `anchorgate proclog --out data/proclog` uses the Windows connected TCP table when available, with a psutil fallback. It sleeps 50 ms during endpoint activity and for one second afterward, and 100 ms while idle. Snapshot work and scheduling add to these delays. Pass `--interval <seconds>` for a fixed positive sleep. `anchorgate proclog-coverage --flows data/flows.csv --proclog data/proclog` reports process-name coverage by flow count and bytes, split by loopback and other destinations. Lifetime host and device attribution prefer exact overlap with one named owner on the same TCP five-tuple. With no exact overlap, they allow a gap of up to two seconds in either direction when there is only one distinct owner in that range. This preserves the historical two-second late allowance and accommodates capture timestamp drift and error in the device clock estimate. Historical records keep their one-hour lookback and two-second lookahead before the sensor's first bounded observation, outside that observation's tolerance.

Host mode: set `ANCHORGATE_SESSION_KEY=process`; extract requires `--proclog` to attribute flows before grouping packets, then label with `--anchors`, `--proclog`, `--flows`, and `--source`. Label prints label/tool/endpoint-kind counts and unlabeled session share. Gateway mode defaults to `ip` and retains IP-based labeling.

In process mode extract reports the count of unknown non-AI flows dropped. Label reports Gate 1 unlabeled count/share among local or mixed sessions and hosted sessions with known process, plus hosted unknown count/share among all sessions. `proclog-coverage` uses the same attribution rules as extraction.

## Prompt 04 collection and dashboard

`anchorgate redteam --minutes-per-hour 20 --max-parallel 2 --runs-log data/runs.jsonl` runs randomized lab clients. `anchorgate agent-runner --tool opencode --model ollama/qwen3:8b --tasks tasks/agent_tasks.txt --workdir data/agentwork` requires a clean main repository, verifies worktree permissions, and stops on main-repository changes. These controls are not a security boundary. `lab-client` accepts `--model`, `--run-id`, `--poll-s`, `--jitter`, `--result-probability`, `--result-size`, `--cycle-s`, `--prompt-size`, `--upload-size`, `--streaming`/`--no-streaming`, `--gap`, `--calls`, and `--chunk-size`. `detect` and `serve` accept `--session-key process --proclog data/proclog`; anchors are never used in detection. The `GET /` dashboard uses local HTML and polls every five seconds. `GET /api/v1/metrics` returns decision counts, expected/unexpected alerts, red-team runs detected/total, abstain rate, mean pcap processing time, and per-pcap timings.

For unattended overnight collection, `scripts/win/collect.ps1 -Minutes 480 -Overnight` uses 45 emulator-minutes per hour, at most two concurrent runs, and `--role-weights A=0.4,B=0.4,C=0.2`. Omit weights for shuffled round-robin. The scheduler chooses `qwen3:4b` or `qwen3:8b` for each emulator run. Agent tasks independently choose `ollama/qwen3:4b` or `ollama/qwen3:8b`; the legacy `agent-runner --model` argument is accepted but does not override randomized task selection. Each task's chosen model is recorded in `data/runs.jsonl`.

Collection restarts a stopped agent up to five times; stopped proclog, sink and redteam workers are also retried, with five seconds between attempts. Capture failure ends collection. The collection directory contains per-attempt stdout/stderr logs and `supervisor.jsonl`; `summary.json` records component launches, exit codes, restart events and launch errors. Tripwire restrictions remain in force across restarts.

`anchorgate serve --only-new` snapshots existing top-level pcap paths at startup and excludes those paths for the server lifetime, including from combined process sessions and manual detection. A pcap already being written at startup is excluded even if it later grows; use a fresh database if earlier stored predictions must not appear.

`collect.ps1` accepts `-RedteamMinutesPerHour N` (3Ã¢â‚¬â€œ60) and `-RoleWeights "A=...,B=...,C=..."`. Each supplied value independently overrides its default; `-Overnight` otherwise keeps 45 minutes/hour and weights 0.4/0.4/0.2. Without `-Overnight` or overrides the defaults remain 20 minutes/hour and shuffled round-robin. The selected values are saved in the collection summary.

### Benign look-alikes (role L)

`anchorgate lab-client --role L --subtype L1|L2|L3 --model qwen3:4b` runs a local-only benign look-alike; omit subtype and model for a random choice. Scheduler `--role-weights` and collect.ps1 `-RoleWeights` accept optional `L`, or `L=1` for L-only collection; old A/B/C strings remain valid. L refuses every Ollama endpoint except HTTP `127.0.0.1:11434` and uses only the local sink on port 18080; it ignores proxies and never executes model output. L anchors carry subtype L1/L2/L3; labeled sessions and flows retain it.

`anchorgate label --runs-log data/runs.jsonl` uses completed emulator run windows as a label-only fallback after anchor overlap and before the benign process-name allow-list. Historic runs require a shared anchor run ID with a single consistent PID and role plus a `python.exe` process observation during the run. Entire session windows must fit from run start to run end plus at most five seconds. Output `label_source` is `anchor`, `run_window`, `process_name`, or empty for unlabeled. Labeling reports reconciliation counts and run-window labels by class.

### P5a demo devices

`serve --gateway-ip <IPv4>` sets the displayed gateway demo-interface address; replay and solo mode show `local`. The gateway launcher supplies the selected interface address. Unknown predictions are shown separately from A/B/C incidents, and their tree confidence is not presented as the final decision confidence.

`anchorgate serve --replay <database> --host 127.0.0.1` opens the existing database read-only, disables capture watching, detection and device ingestion, and shows a Replay badge. Its dashboard starts on the All range; live mode starts on 30 minutes. The selector also offers 6 and 24 hours. Replay does not use the external live run log for expected badges; recorded device run metadata remains available.

`scripts/win/demo-start.ps1 -Subnet <cidr> -InterfaceAlias <name>` starts the gateway demo after checking Ollama on the selected interface. It prints the administrator firewall command without executing it. `demo-stop.ps1` requests capture shutdown and final sanitization before stopping the remaining children. `demo-check.ps1` reports firewall, model, dashboard and free-space checks. Device launchers in `scripts/` (sh) and `scripts/win/` (PowerShell) run the logger with the same anchor directory as the client; see `docs/DEMO.md`.

The dashboard polls every five seconds. Session responses include the provider, a packet-metadata timeline, isolation threshold, and, for supported LightGBM models, three class-specific feature contributions. Direction comparisons use the demo training medians; older stored sessions can lack these fields. `?at=<unix-time>` opens a visibly marked historical review.

For expected badges on remote emulator incidents, run the device logger with `--anchors <local-anchor-directory>`. It sends only run ID, role, PID and run times; matching uses device, PID and time. Markers do not affect sessions, features or classification. If a process has already exited, anchor timestamps bound the marker and can omit trailing quiet time. Ingest is unauthenticated and intended only for the trusted demo subnet.

`anchorgate device-logger --gateway <gateway-ip> [--api-port 8080] [--interval 1] [--poll-interval 0.025]` polls TCP connections directed to the gateway on 11434 or 18080. In the default `legacy` mode it takes one psutil sample and posts it every `--interval` seconds, and a failed post drops that sample; the rest of this paragraph describes `lifetime` and `both`. The default snapshot delay is 25 ms on Windows and Linux. macOS uses psutil and defaults to the POST interval. The logger checks its clock against `GET /api/v1/time` and independently posts up to 500 connection records and 500 run markers per request to `POST /api/v1/devices/{device_id}/proclog`. Failed batches remain queued in memory for retry while the logger runs. The batch carries OS, source IP, clock offset and connection metadata. The gateway verifies the source IP and applies the offset to both ends of an observed lifetime if the optional `seen_until` field is supplied. Each record may also carry the optional `observer` field, `legacy` or `lifetime`, which a logger in `both` mode sets; it is stored as sent. `GET /api/v1/devices` returns gateway and registered devices. `anchorgate serve --demo --proclog data/proclog ...` groups by device and PID. `anchorgate sink --demo` listens on all available interfaces. Restrict the demo API to the trusted subnet with the firewall scripts.

To include HTTPS observations, set `ANCHORGATE_EXTRA_DEVICE_GATEWAYS` to the same comma-separated set of IPv4 addresses on the logger and `serve`. Both samplers accept TCP 443 only for those remote addresses. `POST /api/v1/devices/{device_id}/proclog` rejects the entire batch with HTTP 422 if a record reports port 443 for an unconfigured address. The setting defaults to empty. The Docker Claude override sets it to `172.30.0.21,172.30.0.22`.

`anchorgate lab-client --role A --target-host <gateway-ip>` uses the selected gateway for Ollama and sink. LAN demo targets use literal RFC1918 IPv4 addresses on a directly connected non-VPN subnet. Proxy and MCP settings are ignored or refused in explicit gateway modes. Anchors include hostname, PID and model.

`ANCHORGATE_DEMO_MODEL` overrides the default bundle for `serve`, the Windows demo recording and preflight scripts, and the Docker and solo launchers. The launchers accept an absolute or repository-relative path. An explicit `serve --model` takes precedence. The Docker launcher defaults to `docker-candidate-b.joblib`, and solo and `serve` default to `stage-i-hosted-candidate.joblib`.

`scripts/win/ollama-hold.ps1 on [-Lan] [-Force]` checks the installed version and starts a detached server on loopback or the LAN. `status` reports the current setup. `off [-Force]` restores the tray app. `-Force` permits a restart with established connections.

`scripts/win/docker-demo.ps1 build|start|status|stop [-Recording] [-ClaudeCode]` adds the `recording` Compose profile and the `docker-compose.claude.yml` override when requested; the two combine. Pass `-Recording` to `start`, `status` and `stop` for a run that includes `lookalike-l1` and `lookalike-l3`. `-ClaudeCode` adds the `claude-code` device (`172.30.0.17`), and `start` creates the external login volume `anchorgate-demo-claude-login` if it is missing; the launcher never removes it. `stop` without `-ClaudeCode` refuses while a `claude-code` container exists. Docker stores `ollama_version_start` and `ollama_version_stop` in `run.json`. Windows solo, LAN and Test 2 store `ollama_version` in `<database>.ollama.json`, with Test 2 also including it in `summary.json`. Failed version reads are JSON `null`.

### Test 2 NetBird mode

- Set `ANCHORGATE_NETBIRD_GATEWAY=<gateway-ip>` on the remote device to opt in to a single literal IPv4 gateway in `100.64.0.0/10`. Use the same address with `lab-client --target-host` and `device-logger --gateway`. The route must use the active NetBird interface and the local NetBird peer list must contain the gateway. The logger uses API port 8080. This mode uses the existing route and rejects emulator bind and resolve overrides.
- `demo-device.ps1 -NetBirdGateway <gateway-ip>` and `demo-device.sh ROLE GATEWAY SECONDS --netbird-gateway GATEWAY` supply the same opt-in to the logger and client. The launchers place their anchors under their local `data/collection/test2-netbird/`.
- `demo-start.ps1 -PeerIP <device-ip> [-InterfaceAlias <name>] [-NoBrowser] [-Python <exe>]` selects the NetBird adapter by the route to the device. `demo-check.ps1 -PeerIP <device-ip>` takes the same optional adapter and Python arguments. The scripts inspect the active firewall rules and probe Ollama on loopback. `-NoBrowser` skips dashboard launch. The NetBird parameter set excludes subnet, solo and uplink capture.
- `capture.ps1 -Demo -PeerIP <device-ip> -RunDirectory <run> -StopFile <path>` requires the matching collection summary and a RAW adapter. `verify-no-payload --pcap-dir <run>/pcap` detects payload in the named RAW rotations. The gateway captures TCP 11434 and 18080 only.
- In elevated PowerShell, use `demo-firewall-on.ps1 -PeerIP <device-ip>/32` and `demo-firewall-off.ps1 -NetBird` from the same checkout. The gateway accepts ports 11434, 18080 and 8080 from this peer on the selected adapter.
- Overnight scripts (steps in `TEST2.md`):
  - `run-test2.ps1 -StartAt <HH:mm or ISO> -Hours <0.15-24> -PeerIP <ip> [-Python <path>] [-CheckOnly]`. Exit 0 `OK` or `OK WITH GAPS`, 1 failed, 2 no traffic, 3 payload check failed, 130 stopped early.
  - `sh scripts/test2-schedule.sh install --gateway <ip> --start <ISO> --hours <h> [--replace]`, `show`, `list`, `cancel`, `logs`. A one-time `systemd --user` timer on the device.
  - `sh scripts/test2-device.sh --gateway <ip> --start <ISO> --hours <h> [--plan | --check [--offline-ok]]`. The logger's local copy goes to `device-log/` in the run directory.
  - The overnight scripts set `ANCHORGATE_ATTRIBUTION=both` for their own jobs only, and write one result per attribution to `<run>/rebuild/`.
  - `capture.ps1 ... -PeerIP <ip> -RunDirectory <run> [-Segment rNN]` writes `demo-netbird-ipv4_rNN*.pcap` after a restart.
- `extract` and `label` carry `source=test2-netbird` for these recordings. `train` rejects evaluation-only paths, markers and tagged rows.
