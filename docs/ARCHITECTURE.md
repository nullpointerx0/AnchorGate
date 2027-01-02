# Architecture

## 1. Overview

AnchorGate has two phases that share one code base.

- **Lab phase (training):** lab clients generate traffic and write anchor logs. The gateway captures traffic. Anchors label the traffic, and models are trained and evaluated.
- **Deploy phase (detection):** the gateway captures traffic and runs the trained model on metadata only. There are no anchors. It outputs `benign`, `A`, `B`, `C`, `undecided` or `unknown`, and raises alerts.

```mermaid
flowchart LR
  subgraph LAB["Lab phase (anchors available)"]
    C1[Benign agents] -->|TLS| GW
    C2[Emulators A/B/C] -->|TLS| GW
    C1 -. anchor log .-> ANC[(anchors/*.jsonl)]
    C2 -. anchor log .-> ANC
    GW[Gateway capture] --> PCAP[(pcaps)]
    PCAP --> FE[Feature extraction]
    FE --> SES[(sessions.csv)]
    ANC --> LBL[Labeling]
    SES --> LBL --> LAB_DS[(labeled.csv)] --> TR[Training + calibration]
    TR --> MODEL[(model bundle)]
  end
  subgraph DEPLOY["Deploy phase (metadata only)"]
    D1[Any device] -->|TLS| PI[Pi gateway capture]
    PI --> P2[(pcaps)] --> DET[Detector]
    MODEL --> DET
    DET --> DB[(SQLite)] --> API[REST API] --> SIEM[SIEM / analyst]
  end
```

## 2. Components

| Component | Code | Responsibility | Runs on |
|---|---|---|---|
| Capture | `capture.py` | Raw AF_PACKET capture to rotating pcaps; keeps TLS handshakes, truncates other packets to headers | Gateway (Docker or Pi) |
| Network setup | `netsetup.py` | Docker lab only: forwarding, NAT, DNAT on the gateway | Docker gateway |
| SNI parser | `features/tls.py` | Read the server name from the ClientHello | Everywhere |
| Flow builder | `features/flows.py` | pcap -> packet table -> flow table | Everywhere |
| Session builder | `features/sessions.py` | Packet table -> session feature table | Everywhere |
| Labeling | `labeling.py` | Join anchors to sessions and flows | Lab only |
| Models | `models/` | Baseline bundle, conformal, open-set; later deep models | Train: laptop; infer: Pi |
| Detector | `detect.py` | pcap -> predictions -> alerts | Gateway |
| Store | `store.py` | SQLite: sessions, alerts, processed files | Gateway |
| REST API | `api.py` | Status, alerts, sessions, SIEM export, on-demand detection | Gateway |
| Mock services | `lab/mock_llm.py` | Offline stand-ins for an LLM API, an MCP server and an upload host | Docker lab |
| Lab clients | `lab/clients.py` | Benign agent + emulators A/B/C, write anchors | Docker lab, lab laptops |

## 3. Detection pipeline (deploy phase)

1. **Capture.** Frames on the lab-facing interface go to `<iface>-<timestamp>.pcap.part`. When the file rotates (default 60 s) it is renamed to `.pcap`.
2. **Parse.** For every TCP packet on a TLS port (443 and 8443 by default): timestamp, client/server IP and port, direction (+1 up, -1 down), and payload size from the IP/TCP headers (works on truncated captures). The SNI comes from the first ClientHello of each connection and is cached across files.
3. **Sessionise.** Packets are grouped by client IP and tumbling window (`window_s`, default 60 s). Sessions with no AI-domain traffic are dropped (`ai_domains` in config).
4. **Burst features.** Inside a session, consecutive same-direction packets less than `burst_gap_s` (0.25 s) apart form a burst. Request bursts (up) and response bursts (down) give the features in DATA_SPEC section 4. Working at burst level makes features independent of whether the client reuses one keep-alive connection.
5. **Classify.** The model gives class probabilities.
6. **Open-set check.** If the isolation-forest score is below the training threshold, the decision is `unknown`.
7. **Conformal set.** Classes with `1 - p <= qhat` form the prediction set. If the set has exactly one class, that is the decision; otherwise `undecided`.
8. **Alert.** `A`/`B`/`C` raise a high-severity alert; `unknown` a low-severity one. Everything is stored in SQLite and served by the API.

### Planned model stack (replaces step 5 progressively, see ML_SPEC)

```
packets --> flow encoder (1D CNN/GRU) --> flow vectors --> session model (BiGRU+attention or small transformer)
                                                            + timing GMM log-likelihood features
                                                            --> class probabilities --> open-set --> conformal --> decision
```

The bundle interface (`predict_proba` over a session table) stays the same, so `detect.py` and the API do not change when the model changes.

## 4. Training pipeline (lab phase)

```
anchorgate extract  --pcap-dir data/pcap --out data/sessions.csv [--flows-out data/flows.csv] [--window 60]
anchorgate label    --sessions data/sessions.csv --anchors data/anchors --out data/labeled.csv
anchorgate train    --labeled data/labeled.csv --model-out data/models/baseline.joblib --metrics-out data/metrics.json
```

- Labeling: a session takes the majority label of anchors from the same source IP that overlap its window (±1 s slack). `label_purity` records how clean that was. Sessions with no anchor stay unlabeled and are not used for training.
- The generic pipeline uses chronological 60/20/20 train, calibration and test splits per class (`chrono_split`). P4 uses collection-local cuts at 60% and 75% of elapsed time. It assigns emulator runs by their start and ordinary benign sessions by window start. Leave-one-framework-out and other protocols are in EVALUATION.md.
- The model bundle stores the classifier, class list, feature list, `qhat`, `alpha`, `window_s`, the isolation forest and its threshold, version and metrics.

## 5. Deployment views

### 5.1 Docker lab (laptop, Phase 1)

```
 lab network 172.28.0.0/24 (internal)               wan network 172.29.0.0/24
 ┌───────────────────────────┐                      ┌──────────────────────┐
 │ agent-research  .11       │                      │ mock-llm  .10 :443   │
 │ agent-coding    .12       │   ┌──────────────┐   │  api.mockllm.test    │
 │ emulator-a      .13       ├──►│ gateway .2   ├──►│  mcp.mocktools.test  │
 │ emulator-b      .14       │   │ DNAT+NAT     │   │  files.mockcdn.test  │
 │ emulator-c      .15       │   │ capture eth  │   └──────────────────────┘
 └───────────────────────────┘   └──────────────┘          api :8080 (detect profile)
```

- Clients resolve the AI hostnames to the gateway (`extra_hosts`). The gateway DNATs TCP 443 to the mock server and masquerades. See ADR-006 for why this is DNAT instead of plain routing.
- Capture runs on the gateway's lab interface, so it sees client IPs before NAT, as on the Pi.
- All containers write to `./data` (pcaps, anchors, certs, models, SQLite).

### 5.2 Raspberry Pi (Phase 2)

```
 lab laptops (agents, emulators) ──Wi-Fi──► Pi wlan0 (hotspot, NAT) ──eth0──► internet / mock-llm laptop
                                             └─ capture + api containers (host network)
```

- The Pi is a real router: a NetworkManager hotspot on `wlan0` with NAT to `eth0`.
- `docker-compose.pi.yml` runs `capture` (on `wlan0`) and `api` with host networking.
- Training happens on laptops; the trained bundle is copied to `data/models/` on the Pi.
- Steps: DEPLOYMENT.md.

## 6. Configuration

All settings live in `config.py` and can be overridden with environment variables.

| Variable | Default | Meaning |
|---|---|---|
| `ANCHORGATE_TLS_PORTS` | `443,8443` | Server ports treated as TLS services |
| `ANCHORGATE_AI_DOMAINS` | mock domains + major LLM APIs including `chatgpt.com`, `*.openai.com`, `*.anthropic.com` | SNI patterns that count as AI channels (`*.` = any subdomain) |
| `ANCHORGATE_SESSION_KEY` | `ip` | `ip` gateway sessions or `process` host sessions; host extraction requires anchors and process logs |
| `ANCHORGATE_BENIGN_PROCESSES` | `codex,codex.exe,opencode,opencode.exe,claude,claude.exe,node.exe,ollama.exe` | Names treated as benign when no anchor matches |
| `ANCHORGATE_WINDOW_S` | `60` | Session window length (training value is stored in the bundle and wins at detection) |
| `ANCHORGATE_BURST_GAP_S` | `0.25` | Max same-direction gap inside one burst |
| `ANCHORGATE_ATTRIBUTION` | `legacy` | How flows get a program: `legacy` (what the model was trained with), `lifetime`, or `both` for recording (API.md, Attribution) |
| `ANCHORGATE_EXTRA_DEVICE_GATEWAYS` | empty | Comma-separated IPv4 addresses eligible for device reports and joins on TCP 443. Set on both the device logger and `serve`. |
| `ANCHORGATE_ALPHA` | `0.1` | Conformal miscoverage target (CLI `--alpha` overrides) |
| `ANCHORGATE_ACTOR`, `ANCHORGATE_ANCHOR_DIR`, `ANCHORGATE_CA`, `ANCHORGATE_RESOLVE`, `ANCHORGATE_BIND`, `ANCHORGATE_TIME_SCALE`, `ANCHORGATE_RUN_SECONDS`, `LLM_HOST`, `MCP_HOST`, `UPLOAD_HOST`, `ANCHORGATE_ALLOW_REAL_ENDPOINTS` | see `lab/clients.py` | Lab client settings |
| `ANCHORGATE_NETBIRD_GATEWAY` | unset | Opt in to one Test 2 gateway IPv4 verified by the route and local NetBird peer list |
| `MOCK_TOKEN_DELAY`, `MOCK_CMD_PROB` | `0.03`, `0.25` | Mock server token delay and command probability |

## 7. Data stores

| Path (under `data/`) | Content | Written by |
|---|---|---|
| `pcap/*.pcap` | Captured traffic (headers + handshakes) | capture / gateway |
| `anchors/<actor>.jsonl` | Anchor logs | lab clients |
| `certs/` | Lab CA + server cert | mock-llm |
| `sessions.csv`, `flows.csv`, `labeled.csv` | Feature and label tables | extract / label |
| `models/*.joblib` | Model bundles | train |
| `metrics.json` | Test metrics from training | train |
| `anchorgate.db` | Sessions, alerts, processed files | detect / api |

## 8. Security of the system itself

- The API has no authentication in the starter. It must only be exposed on the lab network. Adding token auth is task OPS-03.
- `POST /api/v1/detect` only accepts paths inside the configured pcap directory.
- The lab CA is throwaway, valid for the mock hosts only, and lives in `data/` (git-ignored).

## 9. Known limitations (state these openly)

| Limitation | Effect | Handling |
|---|---|---|
| MCP over stdio | Never on the network, so invisible | Out of scope |
| TLS-terminating API routers (e.g. OpenRouter) | The real provider is hidden | Router SNIs are listed as AI domains; detection relies on behaviour, not destination |
| ECH | No SNI | Features do not require SNI; `ai_bytes_frac` degrades |
| Very sparse C2 | Few events per window | Longer windows or multi-window aggregation (task ML-07) |
| Mock traffic | Not realistic enough for claims | Real agents from DATA-02 onward |
| NAT in front of the gateway | Many devices share one IP | Place the gateway on the inside of the NAT |
