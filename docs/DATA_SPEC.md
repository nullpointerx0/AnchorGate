# Data specification

Defines every table, file and feature. Code must match this file; if you change one, change both.

## 1. Raw capture (pcap)

Windows host sensor: loopback captures use DLT_NULL (four-byte header), TCP 11434 or 18080 only, with IPv4 snaplen 38 and IPv6 snaplen 58. These limits end before TCP payload. IP and TCP header lengths supply original payload size; unusually long IP headers may leave insufficient metadata and are skipped. `verify-no-payload` checks captured loopback frames and fails closed on unsupported frames. IPv6 extension headers are not currently parsed.

Wi-Fi captures TCP 443 only into `data/pcap/raw/`, snaplen 2048. Once closed, sanitize into `data/pcap/`: retain only client-to-server TLS ClientHello records, ending at the first record boundary or captured length; truncate all other packets at their actual header boundary while retaining original frame length. IPv4 offload artifacts use captured and original record lengths rather than the IPv4 total length. Extract reads only top-level pcaps, never `raw`. Raw Wi-Fi pcaps temporarily contain encrypted TLS traffic and are deleted after sanitization. Capture only consenting lab traffic. Linux gateway capture retains its existing policy.

## Process log

`data/proclog/<UTC-YYYYMMDDTHH>.jsonl` stores TCP ownership sightings as JSON objects. The record depends on `ANCHORGATE_ATTRIBUTION`. A `legacy` record (the default) has `ts`, `pid`, `process_name` (empty if it could not be read), `laddr`, `lport`, `raddr`, `rport` and `status`, written when a connection or its status is first sampled. A `lifetime` record is named and has these fields: `ts` (first seen, Unix seconds), optional `seen_until` (last seen, Unix seconds), `pid`, `process_name`, `laddr`, `lport`, `raddr`, `rport`, and `status` at first observation. New loggers append the first sighting, checkpoints while the socket remains visible, and the final observed timestamp when the socket disappears. Checkpoints share the original `ts`. The gateway's device batch and `device_connections` table also accept optional `seen_until`, corrected by the same clock offset as `ts`. Older observations omit this field and use the historical lookup. A `both` recording holds the two kinds side by side, each with `observer` = `legacy` or `lifetime`; a single logger writes no `observer`. Legacy attribution reads records tagged `legacy` and untagged records without `seen_until`; lifetime attribution reads all others, including older untagged ones. The device batch and the `device_connections` table (column `observer`, added on open) carry the same field.

`data/device-log/*.jsonl` is the device logger's local copy of a `both` recording: one `{"type":"device"}` line, then `{"type":"record"}` lines in the device's clock and `{"type":"clock","offset":...}` lines giving the correction to add.

`anchorgate rebuild` writes per attribution a session CSV with `session_id`, `device_id`, `client_ip`, `process_name`, `pid`, `window_start`, `window_end`, `decision`, `top_label`, `outlier_score` and `role`: the role of the anchors in that window (`L1`-`L3` for look-alikes); else `<role> (no anchor in window)` when the same device and PID have anchors of exactly one role, as when a request did not finish; else `no anchor: <program>`. `comparison.csv` joins them on the session, with `role_`, `decision_`, `top_label_` and `outlier_score_` suffixed by the attribution; an empty cell means the session does not exist under that attribution.

Host logs contain connection metadata. Local or remote ports 11434 and 18080, ports in `ANCHORGATE_AI_ENDPOINTS`, and remote port 443 for the case-insensitive `ANCHORGATE_PROCLOG_PROCESSES` allow-list are eligible. The default allow-list is `codex,codex.exe,opencode,opencode.exe,claude,claude.exe,node.exe,python.exe,ollama.exe,ollama app.exe`.

Device `rport` is one of 11434, 18080 or 443. Only 443 requires `raddr` to appear in `ANCHORGATE_EXTRA_DEVICE_GATEWAYS`, an empty-by-default list of IPv4 addresses. Port 443 uses the existing integer column in `device_connections` and the same tuple and timestamp fields in both attribution streams.

## 2. Anchor log (lab only)

One JSON object per line in `data/anchors/<actor>.jsonl`. Pydantic model: `schemas.Anchor`.

| Field | Type | Meaning |
|---|---|---|
| `ts_start` | float | Unix time the request started (client side) |
| `ts_end` | float | Unix time the response finished |
| `src_ip` | str | Client IP as seen by the gateway (lab-side, before NAT) |
| `actor` | str | Program instance, e.g. `agent-research`, `emulator-a` |
| `label` | `benign` \| `A` \| `B` \| `C` | Ground-truth class |
| `event` | str | `llm_call`, `tool_call`, `thread_create`, `c2_poll`, `c2_post`, `upload` |
| `dst_host` | str | Hostname requested (becomes the SNI) |
| `request_bytes` | int | Request body size (plaintext, before TLS) |
| `response_bytes` | int | Response body size (plaintext) |
| `run_id` | str | Random id per client process start |
| `pid` | int | Client process ID (0 when absent) |
| `model` | str | Model used by the lab client (empty in older anchors) |
| `device_id` | str | Client hostname (empty in older anchors) |
| `lport` | int | Client TCP local port (0 when unavailable) |
| `rport` | int | Destination TCP port (0 for legacy anchors) |

Rules: one line per HTTP request; written after the response completes; never contains secrets or prompt text.

Real agent frameworks (DATA-02) must emit the same schema, through a wrapper around their HTTP client or an OpenTelemetry exporter that converts spans into this format.

## 3. Packet table (in memory)

Produced by `features.flows.read_packets` / `load_pcaps`. One row per TCP packet with payload > 0 on a configured service port.

| Column | Type | Meaning |
|---|---|---|
| `ts` | float | Capture timestamp |
| `flow_key` | str | `client_ip:client_port-server_ip:server_port` |
| `client_ip`, `server_ip` | str | Client = the side not on a TLS port |
| `client_port`, `server_port` | int | |
| `dir` | int | +1 client->server (up), -1 server->client (down) |
| `size` | int | TCP payload bytes, from IP total length minus headers |
| `pcap_file` | str | Source file name |
| `sni` | str | Server name of the flow ("" if unknown) |

## 4. Flow table (`flows.csv`)

Produced by `build_flows`. One row per TCP connection.

| Column | Meaning |
|---|---|
| `flow_key`, `client_ip`, `server_ip`, `client_port`, `server_port`, `sni` | Identity |
| `start_ts`, `end_ts`, `duration` | First and last payload packet |
| `pkts_up`, `pkts_down`, `bytes_up`, `bytes_down` | Payload packet and byte counts |
| `first_sizes` | JSON list of signed payload sizes of the first 32 payload packets (+up, -down): input for the flow encoder |
| `first_iats` | JSON list of inter-arrival times (s) for the same packets |
| `pcap_file` | First file the flow appeared in |
| `label` | Added by `label_flows` (lab only) |

## 5. Session table (`sessions.csv`, `labeled.csv`)

Produced by `build_sessions`. A session = all TLS packets from one `client_ip` in one tumbling window `[k*W, (k+1)*W)`. Sessions without an AI-domain SNI or configured AI endpoint are dropped. Default AI domain patterns include `chatgpt.com`, `*.openai.com`, and `*.anthropic.com`.

### 5.1 Meta columns

| Column | Meaning |
|---|---|
| `session_id` | `<client_ip>@<window_start as int>` |
| `client_ip` | |
| `window_start`, `window_end` | Unix times |
| `pcap_files` | `;`-joined source files |

### 5.2 Features (`FEATURE_COLUMNS`, in model input order)

Burst = consecutive packets in the same direction with gaps < `burst_gap_s` (0.25 s). Up-bursts approximate requests; down-bursts approximate responses (including streamed tokens).

| # | Feature | Definition | Why it helps |
|---|---|---|---|
| 1 | `n_packets` | Payload packets in the window | Activity level |
| 2 | `n_flows` | Distinct TCP connections | Connection reuse vs. new connections |
| 3 | `n_sni` | Distinct non-empty SNIs | Agents use LLM + tools; B uses LLM + an upload host |
| 4 | `ai_bytes_frac` | Bytes to AI domains / all bytes | B sends much of its data to a non-AI host |
| 5 | `bytes_up` | Total upstream payload bytes | Prompt and context size, exfiltration |
| 6 | `bytes_down` | Total downstream payload bytes | Response size |
| 7 | `down_up_ratio` | bytes_down / max(1, bytes_up) | LLM answers are large; C2 polls are small |
| 8 | `n_bursts_up` | Number of request bursts | Request count |
| 9 | `n_bursts_down` | Number of response bursts | |
| 10-12 | `burst_up_mean/std/max` | Stats of request burst sizes | Context growth, padding |
| 13-15 | `burst_down_mean/std/max` | Stats of response burst sizes | Streaming vs. fixed replies |
| 16 | `burst_down_dur_mean` | Mean duration of response bursts (s) | Token streaming takes time; C2 replies are instant |
| 17 | `req_gap_mean` | Mean gap between request burst starts (s) | Loop speed |
| 18 | `req_gap_std` | Std of those gaps | |
| 19 | `req_gap_cv` | std / mean | Regularity: low = beacon-like |
| 20 | `req_gap_min` | Smallest gap | |
| 21 | `req_gap_max` | Largest gap | |
| 22 | `req_size_slope` | Linear slope of request burst size over request index | Agents resend a growing context, so requests get bigger |
| 23 | `active_frac` | Total burst time / window length | Busy vs. idle |

Missing values are 0 (e.g. gap stats with fewer than 2 requests). There must be no NaN in `FEATURE_COLUMNS`.

### 5.3 Label columns (lab only)

| Column | Meaning |
|---|---|
| `label` | Majority anchor label, or "" if no anchor overlaps (excluded from training) |
| `n_anchors` | Matching anchors |
| `label_purity` | Share of matching anchors with the majority label (expect 1.0 when each IP is one actor) |

## 6. Dataset layout for release (task DATA-05)

```
anchorgate-dataset-vX/
  README.md            dataset card (section 8)
  sessions.parquet     session table + labels (no raw pcaps)
  flows.parquet        flow table + labels
  anchors.parquet      anchors with src_ip pseudonymised
  splits/              json lists of session_ids for each protocol in EVALUATION.md
  runs.csv             run_id, framework, provider, model, task type, date, client OS
```

Raw pcaps are kept privately by the team and are not released (they contain lab IPs and handshakes).

## 7. Collection protocol (per run)

1. NTP-sync every machine; record the clock offset in `runs.csv`.
2. One actor per source IP per run (keeps labels pure). On the Pi, give each laptop or VM a fixed DHCP lease.
3. Record framework, version, provider, model and task type for every benign run.
4. Run at least 30 minutes per actor per configuration.
5. After the run: `extract`, then `label`. Check that `label_purity` is at least 0.95 and the unlabeled share is under 5%. Investigate if not.

## 8. Dataset card fields

Motivation; collection setup (hardware, network, dates); agent frameworks and versions; LLM providers and models; emulator descriptions (classes A/B/C) and their limits; class counts; known biases (lab network, few frameworks, mock vs. real providers); anonymisation; license; contacts; how to cite.

## 9. Privacy and retention

- Only lab traffic from team-owned devices is captured.
- Pcaps are stored on team machines only and deleted after the project unless the team agrees otherwise.
- Released tables contain no payloads, no prompts, no API keys and pseudonymised IPs.

## Planned host-mode anchor labeling (prompt 03)

Superseded: session grouping and features use proclog only; anchors are used afterward for labels by matching PID and time, with flow ports checked when available.

## Host-mode tables

With `ANCHORGATE_SESSION_KEY=process`, extract attributes each flow before constructing sessions. Use the latest client-side process record matching local port, remote address and remote port in [flow start - 3600 s, flow start + 2 s]. Process sessions group by `(process_name, pid, window)`; `session_id` is `process_name:pid@window_start`. Unknown non-AI flows are excluded and counted; unknown AI flows group by destination SNI (or IP:port when SNI is absent) and window, with ID `unknown:<destination>@<window_start>`. Known process sessions include non-AI traffic only in windows with AI traffic. `pid` and `process_name` carry process-log attribution; `n_anchors` is added during labeling. The lab anchor label and actor take precedence over the configured benign process allow-list; unmatched processes remain unlabeled. `tool` is the anchor actor or normalized benign process name, and `source` is the supplied collection source. `endpoint_kind` describes AI traffic: `local` for configured AI endpoints, `hosted` for AI domains, `mixed` for both, and `unknown` when no AI traffic is present. Non-AI sink traffic does not determine endpoint kind. Anchor-derived labels are for training only.

Gate 1 scope includes all local and mixed sessions plus hosted sessions with a known process. Hosted unknown sessions are reported separately as unattributable (privacy filter), with their count and share of all sessions. The gate remains unlabeled share below 10% within the scoped sessions.

### Attribution gap
Anchors never change session construction or features. During labeling, match an anchor to the same PID and overlapping session window, checking ports against session flows when available. Anchored flows without the same PID in the process log are reported by role. On the existing Gate 1 data, proclog missed 12 B flows and one A flow; scoped unlabeled was 7/427 (1.64%).

## Collection run records

`data/runs.jsonl` records each agent task with its chosen `model`, `tool`, `task_id`, `start`, `end`, and `exit_code`. Red-team records include role, PID, run ID, timing, model, parameters and optional relative `role_weights`. `data/collection/<timestamp>/supervisor.jsonl` contains component restart and failure reasons; `summary.json` includes per-component launch counts, exit codes, restart counts/events and launch errors. These files are private ignored collection data.

### Benign look-alike subtype

Anchors and labeled sessions/flows have optional `subtype`: `L1`, `L2`, or `L3` for role L and an empty string for legacy or normal anchors. Role L retains label `benign`; subtype is lab labeling metadata and is not a model feature or a detection input. PID/time/flow attribution requirements still apply.

### Run-window label provenance

After anchor overlap, a completed A/B/C/L emulator run may label a session whose process-log PID matches the unique PID agreed by all anchors for that run, whose role agrees with those anchors, and whose PID is observed as `python.exe` within the run. The entire session window must lie between the logged start and end plus five seconds; missing, conflicting, or unverifiable runs are not used. `label_source` is `anchor`, `run_window`, `process_name` for benign allow-listed real processes, or empty for unlabeled. `subtype` identifies L1/L2/L3; both fields are label metadata, not features. Future scheduler records include child effective PID, executable and command-line identity.

## P5a demo capture and device attribution

`demo-ipv4_*.pcap` and `demo-ipv6_*.pcap` contain header-only Ethernet EN10MB snapshots for TCP 11434/18080 (54 and 74 bytes respectively). Capture rejects malformed TCP headers and unsupported link types; IPv6 extension headers and non-first fragments are excluded. No demo-port payload is written. Existing separate hosted TCP 443 capture retains its documented sanitizer and raw-rotation policy. Device connection records carry device id, OS, source IP, PID, process name, local/remote IP and port, timestamp and round-trip clock-offset estimate. Gateway storage corrects timestamps by adding the offset. Demo live sessions group by device, process and PID in the existing window and use the same 23 feature calculations; packet-level latest tuple attribution is bounded to one hour. Short connections may be missed between one-second logger polls.

The Docker Claude override also writes Ethernet `demo-claude_*.pcap` rotations with the same epoch boundaries and packet timestamps. It retains the TCP headers and any ClientHello prefix permitted by the hosted sanitizer. The gateway applies that rule in memory before writing the packet. The archived `run.json` includes the enabled HTTPS address list in `extra_device_gateways`, and `claude_gateway_exit_status` only if the TLS relay exited unexpectedly.

## Test 2 NetBird collection

Each gateway run lives under `data/collection/test2-netbird/<run-id>/`. Its `summary.json` records `collection: "test2-netbird"`, `never_train: true`, peer and gateway IPv4, adapter, and UTC start/end times. The run contains `pcap/`, `proclog/`, logs, and a SQLite recording with device process metadata and session results. Store derived flow and session exports in the same run directory. Extracted and labeled CSVs carry `source=test2-netbird`.

An overnight run directory (`TEST2.md`) also holds:

| File | Content |
|---|---|
| `STATUS.md`, `status.json`, `events.log` | outcome, checks, counts, restarts and peer-unreachable periods. The latest status is also written one level up |
| `pcap/`, `sanitized/`, `salvage/` | original rotations, header-only copies used for results, whole records of cut-off files |
| `demo-*.sqlite` (the live database) | device records of both samplers (`observer`, `seen_until`) as received. Never rewritten by a rebuild. In its `device_runs`, a running workload spans process start to now; after it exits, first request start to last reply end |
| `proclog/` | the laptop's process log, both samplers |
| `rebuild/legacy.sqlite`, `rebuild/lifetime.sqlite` | device records plus the sessions rebuilt from `sanitized/` under that attribution |
| `rebuild/legacy.csv`, `rebuild/lifetime.csv`, `rebuild/comparison.csv`, `rebuild/summary.md` | the outputs of `anchorgate rebuild`. The CSVs carry `source=test2-netbird` |
| `rebuild/attributed-flows-<attribution>.csv` | one row per flow: `flow_key`, client and server address and port, `device_id`, `pid`, `process_name`, `first_ts`, `last_ts`, `packets`, `source` |
| `rebuild/variants.json` | per attribution: sessions, by role, device, program and verdict, and upload flows with and without a program |

The device's own run directory (`<UTC stamp>-device-<hex>/`, copied to `nebula/` by hand) holds `anchors/`, `device-log/` (the logger's local copy of its records and clock offsets), `events.log`, `summary.json`, `clock-offset.jsonl` (one gateway clock sample a minute) and `runs.jsonl`: `run_id` (starts with the role), `role`, `subtype`, `params`, `scheduled_start`, `scheduled_end`, `start`, `end`, `pid`, `exit_code`, `result` and `requests`.

`demo-netbird-ipv4_*.pcap` uses classic pcap link type 101 (RAW IP) and a 40-byte IPv4 snapshot through the minimum TCP header. The reader, sanitizer and verifier also understand named IPv6 RAW files with a 60-byte minimum header snapshot. The configured peer and the live capture are IPv4. The CLI and evaluation scripts refuse Test 2 paths, evaluation-only summaries and tagged rows as training or calibration inputs.
