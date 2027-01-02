# Deployment: local Docker test, then Raspberry Pi

Two phases:

1. **Phase 1, local Docker:** the whole lab (gateway, mock AI services, 5 traffic clients) runs on one laptop. Use it to check the pipeline end to end.
2. **Phase 2, Raspberry Pi:** the Pi becomes the real Wi-Fi gateway for lab laptops, captures their traffic and runs detection.

A native no-Docker run (`scripts/local_smoke.py`) also exists for Linux machines and CI.

---

## Phase 1: local Docker test

### 1.1 Requirements

- Docker Engine 24+ with Compose v2 (Linux), or Docker Desktop with the WSL2 backend (Windows/macOS).
- About 2 GB free disk and 2 CPU cores.
- No API keys and no internet access to AI providers are needed; everything is mocked.

### 1.2 One-command smoke test

```bash
./scripts/docker_smoke.sh 6        # 6 minutes of traffic, then extract -> label -> train -> API
```

On Windows, run it from a WSL2 shell in the repo folder, or run the steps in 1.3 from PowerShell.

Expected output (counts vary between runs):

```
packets=26024 sessions=90 -> /data/sessions.csv
anchors=807 sessions=90 labels={'benign': 36, 'A': 18, 'C': 18, 'B': 17, '(unlabeled)': 1}
{"macro_f1_top": ..., "conformal_coverage": ..., ...}
{"model_loaded":true, ..., "pcaps_processed":6, ...}
[smoke] PASS.
```

These numbers come from mock traffic. They show the pipeline works, nothing more.

### 1.3 Step by step

```bash
# 1. Build and start the lab. TIME_SCALE < 1 makes clients sleep less (denser traffic).
TIME_SCALE=0.15 docker compose up -d --build
docker compose ps                      # 7 services Up
docker compose logs -f gateway         # "[gateway] ... forwarding+NAT on" and "[capture] iface=eth0"

# 2. Let it run for 5 to 10 minutes. Pcaps appear in ./data/pcap, anchors in ./data/anchors.

# 3. Stop traffic so the last pcap is closed.
docker compose stop agent-research agent-coding emulator-a emulator-b emulator-c gateway

# 4. Build features, label, train.
docker compose run --rm tools anchorgate extract --pcap-dir /data/pcap --out /data/sessions.csv --flows-out /data/flows.csv --window 20
docker compose run --rm tools anchorgate label --sessions /data/sessions.csv --anchors /data/anchors --out /data/labeled.csv
docker compose run --rm tools anchorgate train --labeled /data/labeled.csv --model-out /data/models/baseline.joblib --metrics-out /data/metrics.json

# 5. Start the API (it processes every pcap in /data/pcap).
docker compose --profile detect up -d api
curl localhost:8080/api/v1/status
curl "localhost:8080/api/v1/alerts?limit=5"
# Swagger UI: http://localhost:8080/docs

# 6. Clean up.
docker compose --profile detect down
```

Use a short window (`--window 20`) for short runs so there are enough sessions. Use the default 60 s for real data.

### 1.4 How the Docker network works

- `lab` network (172.28.0.0/24, internal): the 5 clients and the gateway's lab side (`.2`).
- `wan` network (172.29.0.0/24): the gateway's wan side (`.2`), the mock server (`.10`) and the API.
- Clients resolve `api.mockllm.test`, `mcp.mocktools.test` and `files.mockcdn.test` to the gateway (`extra_hosts`). The gateway DNATs TCP 443 to the mock server and masquerades.
- Capture runs on the gateway's lab interface, so client IPs are visible before NAT, as on the Pi.
- Why DNAT and not plain routing: Docker 28+ drops packets on one bridge that are addressed to a container on another bridge (ADR-006). The captured TLS metadata is the same.

### 1.5 Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `data/anchors` stays empty | Clients cannot reach the mock server | `docker compose logs gateway` should show `forwarding+NAT on, tcp [443] -> 172.29.0.10`; check `docker compose logs mock-llm` |
| `iptables: Permission denied` in gateway | Missing capability | Keep `cap_add: [NET_ADMIN, NET_RAW]` |
| `IP forwarding is off` | sysctl not applied | Keep `sysctls: net.ipv4.ip_forward: "1"` |
| `need at least 2 classes` in train | Too little traffic | Run longer or use `--window 20` |
| Subnet conflict on start | 172.28/172.29 already used | Change the subnets and IPs in `docker-compose.yml` consistently |
| API shows `model_loaded: false` | No model at `/data/models/baseline.joblib` | Run step 4 first; the API loads the model within 5 s of it appearing |

---

## Phase 2: Raspberry Pi gateway

> The Pi steps below follow standard Raspberry Pi OS (Bookworm) tooling. They have not been run on your specific Pi yet, so check each step's output. Record anything that differs in this file (task OPS-01).

### 2.1 Hardware and network

```
lab laptops (Wi-Fi) â”€â”€â–º Pi wlan0 (hotspot "AnchorGate-Lab", NAT) â”€â”€â–º Pi eth0 â”€â”€â–º router / internet
                                â”‚
                                â””â”€ capture + api containers (host network)
```

- Raspberry Pi 4 (4 GB+) or Pi 5, 32 GB+ microSD or USB SSD, Ethernet uplink.
- Only team laptops join the hotspot (EMULATION_AND_ETHICS section 4).

### 2.2 Base setup

```bash
# Raspberry Pi OS Lite 64-bit (Bookworm). Then:
sudo apt update && sudo apt full-upgrade -y
sudo timedatectl set-ntp true            # clocks must be synced for anchors
curl -fsSL https://get.docker.com | sh   # official Docker convenience script
sudo usermod -aG docker $USER && newgrp docker
git clone <your repo url> anchorgate && cd anchorgate
```

### 2.3 Make the Pi a Wi-Fi gateway

Bookworm uses NetworkManager. A hotspot connection with IPv4 "shared" gives DHCP and NAT to `eth0`:

```bash
sudo nmcli device wifi hotspot ifname wlan0 ssid AnchorGate-Lab password '<strong password>'
nmcli connection show                    # note the hotspot connection name, e.g. "Hotspot"
sudo nmcli connection modify Hotspot connection.autoconnect yes
ip addr show wlan0                       # typically 10.42.0.1/24
```

Give each lab laptop a fixed address (one actor per IP keeps labels clean). Either set a static IP on each laptop inside 10.42.0.0/24, or add dnsmasq host entries under `/etc/NetworkManager/dnsmasq-shared.d/`.

### 2.4 Run capture and API

```bash
CAPTURE_IFACE=wlan0 docker compose -f docker-compose.pi.yml up -d --build
docker compose -f docker-compose.pi.yml logs -f capture   # "[capture] iface=wlan0"
```

### 2.5 Collect lab data through the Pi

On each lab laptop (joined to `AnchorGate-Lab`):

- **Mock mode (first test):** run `anchorgate mock-llm --certs ./certs --port 443` on one laptop on the **eth0 side** of the Pi, so traffic crosses the Pi. Point the other laptops' hosts file at it for the three `*.test` names, copy `certs/ca.pem` to them, and run `anchorgate lab-client --role <role>` with `ANCHORGATE_CA` and `ANCHORGATE_ANCHOR_DIR` set.
- **Real agents (DATA-02):** run the agent frameworks with their anchor wrappers, against team-owned accounts.

Then copy anchors and pcaps to a training laptop:

```bash
rsync -av pi@<pi-ip>:anchorgate/data/pcap/ data/pcap/
rsync -av <laptop>:anchors/ data/anchors/
```

### 2.6 Train on a laptop, deploy to the Pi

```bash
anchorgate extract --pcap-dir data/pcap --out data/sessions.csv
anchorgate label --sessions data/sessions.csv --anchors data/anchors --out data/labeled.csv
anchorgate train --labeled data/labeled.csv --model-out data/models/baseline.joblib
scp data/models/baseline.joblib pi@<pi-ip>:anchorgate/data/models/
```

The Pi API loads the model within 5 s. Check it:

```bash
curl http://<pi-ip>:8080/api/v1/status
curl "http://<pi-ip>:8080/api/v1/alerts?limit=5"
```

### 2.7 Performance check (EVALUATION E7)

```bash
docker stats --no-stream
du -sh data/pcap
time anchorgate detect --pcap data/pcap/<one file>.pcap --model data/models/baseline.joblib --db /tmp/t.db
```

### 2.8 Pi troubleshooting

| Symptom | Fix |
|---|---|
| Laptops get no IP | `nmcli connection up Hotspot`; check `journalctl -u NetworkManager` |
| Laptops have no internet | Check that `eth0` has a route: `ip route` |
| Capture sees nothing | `CAPTURE_IFACE` must be the hotspot interface (`wlan0`); the container needs `NET_RAW` and host networking |
| Clock skew between Pi and laptops | `timedatectl status` on all machines; anchors need Â±0.5 s |
| SD card filling up | Reduce retention: delete processed pcaps older than N days (task OPS-02) |

## Windows host sensor

Use Python 3.11-3.13 (we use 3.13), Npcap loopback support, Wireshark dumpcap, and the project `.venv`. Capture only traffic for which all participants have agreed. By default, the script selects the connected non-VPN, non-virtual adapter with the lowest effective IPv4 default-route metric (route plus interface metric), prints its name and IPv4 address, and refuses to start without an eligible default route. Pass `-NetworkInterface 'Ethernet'` to select an adapter explicitly; it must also have a default route. The script checks that the loopback adapter supports DLT_NULL before starting. Loopback IPv4 and IPv6 use TCP 11434 and 18080 filters and respective snap lengths 38 and 58; The selected network adapter captures only TCP 443. Raw Wi-Fi files temporarily contain encrypted traffic under `data/pcap/raw/`, and the sanitizer moves closed sanitized files to `data/pcap/`. Do not extract raw files.

```powershell
.\scripts\win\capture.ps1 -LoopbackInterface 'Adapter for loopback traffic capture'
# In another terminal:
.\.venv\Scripts\anchorgate.exe proclog --out data/proclog
# After stopping both with Ctrl+C:
.\.venv\Scripts\anchorgate.exe verify-no-payload --pcap-dir data/pcap
.\.venv\Scripts\anchorgate.exe extract --pcap-dir data/pcap --out data/sessions.csv
```

**Attribution.** The default, `legacy`, needs nothing. To record a run that can be scored both ways (Test 2), set the variable in every PowerShell window before starting anything, on the gateway and on each device:

```powershell
$env:ANCHORGATE_ATTRIBUTION = 'both'
.\scripts\win\demo-start.ps1 -Subnet <cidr> -InterfaceAlias <name>   # devices: demo-device.ps1 (or .sh with export)
```

After `demo-stop.ps1`, collect each device's `data/device-log/` and anchor folder and run `anchorgate rebuild` (API.md). Use the same checkout on every device: kits built before this setting record legacy samples only.

The unattended agent runner uses the isolated, git-ignored worktree `data/agentwork`; it must never run against the main repository root.

The main repository must be clean before starting the agent runner. The worktree location guard, OpenCode permission rules, and before/after Git status tripwire are not a security boundary; detected changes are left in place.

The runner excludes `.ai/` from its clean-state and tripwire checks. It uses worktree-local OpenCode V1 rules: deny external directories, web access, task/doom-loop tools and shell commands except `git status`, `git diff`, `rg` and `python -m pytest` patterns. The allowed shell patterns and tripwire are not a security boundary.

For overnight collection use `.\scripts\win\collect.ps1 -Minutes 480 -Overnight` (adjust the duration as needed). The supervisor retries failed workers, caps agent restarts at five, and keeps capture active unless capture itself fails. Per-attempt logs and a component summary are under `data/collection/<timestamp>/`. Emulator HTTP errors and scheduler child shutdown timeouts include a UTC ISO timestamp, role, run ID, and process ID for attribution. Overnight redteam uses 45 minutes per hour, maximum parallelism 2, and weights A 0.4, B 0.4, C 0.2; parameter ranges remain unchanged.

To customize collection without changing defaults, for example: `.\scripts\win\collect.ps1 -Minutes 480 -RoleWeights "A=0.6,B=0.3,C=0.1" -RedteamMinutesPerHour 50`. Explicit options also override corresponding overnight values. For a new live dashboard without reprocessing prior pcaps, pass `--only-new` to `anchorgate serve` and use a fresh database; files already present at startup, including active files, are excluded for that server run.

`collect.ps1` passes `auto` to capture, which selects the active eligible default-route adapter by metric. Loopback remains selected by name.

The default `anchorgate serve` model is `data/models/stage-i-hosted-candidate.joblib`, the Stage I hosted-augmented LightGBM demo candidate. It includes all look-alike runs in training; the earlier held-out look-alike results do not measure it. See `results/stage-i/` for candidate training and evaluation. The previous demo model remains at `data/models/p5-demo-lightgbm.joblib`; set `$env:ANCHORGATE_DEMO_MODEL="data/models/p5-demo-lightgbm.joblib"` in PowerShell to switch back for subsequent serve, demo and recording launches in that environment. Remove the variable to restore the launch mode’s default model; explicit `--model` takes precedence for serve. The Docker demo defaults to `docker-candidate-b.joblib`. Windows demo recording uses the Stage I hosted candidate; existing break-glass packages retain their recorded model and decisions. Model files are ignored by git and are not contained in the Git bundle.

## P5a Stage A: home LAN backend check

Only run this on a network whose users have agreed to capture. Choose the gateway interface and its real IPv4 subnet. The sample below uses Wi-Fi, gateway `192.168.1.9` and subnet `192.168.1.0/24`, which were observed at preparation time; verify them again because hotspot addresses may differ. `Get-NetIPAddress -InterfaceAlias Wi-Fi -AddressFamily IPv4` shows the current IP and prefix.

In an **Administrator PowerShell**, from the project root, enable the narrow firewall rules:

```powershell
.\scripts\win\demo-firewall-on.ps1 -Subnet "192.168.1.0/24" -InterfaceAlias "Wi-Fi"
```

The script also scopes TCP 8080 for logger API traffic. It requires exactly one existing `Block-Ollama-LAN` rule and does not authenticate clients inside the demo subnet. It creates a subnet-scoped allow rule and narrows `Block-Ollama-LAN` to the configured non-demo interfaces; it does not create a separate block rule for other sources on the demo interface. Other firewall rules also affect effective access. When finished, in the same elevated shell run:

```powershell
.\scripts\win\demo-firewall-off.ps1
```

Use the running Ollama app with Expose to network enabled and context length 16384; ensure qwen3:4b is installed. In separate normal PowerShell windows at the project root start, in this order:

```powershell
.\.venv\Scripts\anchorgate.exe proclog --out data/proclog
.\.venv\Scripts\anchorgate.exe sink --demo
.\.venv\Scripts\anchorgate.exe serve --db data/p5-home.sqlite --pcap-dir data/pcap --proclog data/proclog --demo --only-new
.\scripts\win\capture.ps1 -NetworkInterface "Wi-Fi" -LoopbackInterface "Adapter for loopback traffic capture" -Demo
```

Use a new database name for each test and start serve before capture so `--only-new` does not exclude the active new capture. On nebula, in an existing project checkout with its venv and dependencies installed, run the following in separate terminals for ten minutes, replacing the gateway IP if needed:

```bash
cd ~/AIML_Proj-p5a
.venv/bin/anchorgate device-logger --gateway 192.168.1.9
# terminal 2
cd ~/AIML_Proj-p5a
ANCHORGATE_ANCHOR_DIR="$PWD/data/p5-home-anchors" .venv/bin/anchorgate lab-client --role A --target-host 192.168.1.9 --model qwen3:4b --run-seconds 600
# terminal 3
cd ~/AIML_Proj-p5a
ANCHORGATE_ANCHOR_DIR="$PWD/data/p5-home-anchors" .venv/bin/anchorgate lab-client --role L --subtype L2 --interval-s 30 --target-host 192.168.1.9 --model qwen3:4b --run-seconds 600
```

After both emulators exit, stop capture with Ctrl+C and wait for its final sanitize; wait another 15 seconds for serve to process the last rotation, then stop logger, serve, sink and proclog. The Ollama app can remain running. Copy nebula `data/p5-home-anchors/*.jsonl` to a gateway directory by a method available on your LAN, then run:

```powershell
.\.venv\Scripts\anchorgate.exe verify-no-payload --pcap-dir data/pcap
.\.venv\Scripts\python.exe scripts/p5_lan_report.py --db data/p5-home.sqlite --device "<nebula-hostname>" --anchors data/p5-home-anchors
```

Use `hostname` on nebula for the exact device name; omit `--anchors` if no copy is available. The report matches device and PID and applies the registry latest clock offset to anchors; this is approximate for older anchors if the offset changed. A one-second poll can miss short connections. The demo-port captures contain no payload, but the separate existing hosted-443 capture retains its previous TLS ClientHello/raw-rotation policy.

On a teammate using OpenCode, configure only that project or worktree with `opencode.json` provider `ollama` using `@ai-sdk/openai-compatible`, `options.baseURL` = `http://<gateway-ip>:11434/v1`, and a model entry for `qwen3:4b` (or `qwen3:8b`). Run OpenCode with `--model ollama/qwen3:4b` and the device logger alongside it.

The dashboard refreshes every five seconds. To show expected badges for remote emulator sessions, give the remote device logger `--anchors` pointing to the directory used by `ANCHORGATE_ANCHOR_DIR`. Older predictions may not include packet timelines or explanations. LightGBM demo predictions include class-specific feature contributions; HistGradientBoosting remains selectable but does not provide them.

Run the firewall scripts in elevated PowerShell. The on script allows inbound 11434, 18080 and 8080 from the given private subnet on all profiles, then limits `Block-Ollama-LAN` to `Ethernet` and `Ethernet 2` by default. Override `-BlockedInterfaceAlias` if the non-demo interfaces have different names. The script validates interfaces and fails on errors; run the off script first if a demo allow rule exists. Off restores the block to Any and removes current and legacy AnchorGate demo rules. Automated tests mock the firewall; they do not change system rules.

Example project-local `opencode.json` on the Windows teammate (replace the sample IP):

```json
{
  "$schema": "https://opencode.ai/config.json",
  "provider": {
    "ollama": {
      "npm": "@ai-sdk/openai-compatible",
      "name": "Ollama (gateway)",
      "options": {"baseURL": "http://192.168.1.9:11434/v1"},
      "models": {"qwen3:4b": {"name": "Qwen3 4B"}}
    }
  }
}
```
