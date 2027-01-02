# AnchorGate demo

For the separate offline walkthrough of three recorded sessions, run `./scripts/win/explainer.ps1`. See the [explainer guide](../explainer/README.md).

Use a network whose participants agreed to capture. Gateway and devices share a private LAN; there is no exit node. The examples use Wi-Fi, gateway `192.168.1.9`, subnet `192.168.1.0/24`: verify both addresses before starting. The demo API is unauthenticated, so use only a trusted subnet. The demo model includes look-alike evaluation holdouts; do not interpret demo performance as a held-out evaluation.

Network choices: phone hotspot using its Wi-Fi subnet; Windows Mobile Hotspot using interface `Local Area Connection* 12` and typically `192.168.137.0/24`; or a travel router/switch using its actual interface and subnet. Verify the current interface address and firewall aliases. No internet is needed for demo traffic after setup. To review a recorded run, use `anchorgate serve --replay <db> --host 127.0.0.1`; the Replay badge is visible and All is the default range.

## Setup

1. Connect all devices to the hotspot or trusted LAN. On the Windows gateway run `Get-NetIPAddress -InterfaceAlias Wi-Fi -AddressFamily IPv4` to verify the address. Install the project environment, Npcap/Wireshark and the demo model; install qwen3:4b and qwen3:8b beforehand.
2. In Administrator PowerShell, at the repo root, run `./scripts/win/demo-firewall-on.ps1 -Subnet '192.168.1.0/24' -InterfaceAlias 'Wi-Fi'`. The default block aliases are `Ethernet` and `Ethernet 2`; specify `-BlockedInterfaceAlias` if these differ. Verify the firewall change before proceeding.
3. For the 5 January review, use the held Ollama server on the gateway. Run `./scripts/win/ollama-hold.ps1 on -Lan` in normal PowerShell for network clients. The start and check scripts verify that Ollama answers on the chosen interface.
4. In normal PowerShell run `./scripts/win/demo-start.ps1 -Subnet '192.168.1.0/24' -InterfaceAlias 'Wi-Fi'`. It prints the firewall command, checks Ollama via the selected interface and loads qwen3:4b with a 30-minute keep-alive before starting any jobs. It then starts the logger, sink, server and capture, opens the dashboard and prints the database path. Run `./scripts/win/demo-check.ps1 -Subnet '192.168.1.0/24' -InterfaceAlias 'Wi-Fi'` and resolve any FAIL. The check reports whether 4b is loaded before and after testing 8b followed by 4b. Allow time for both models to answer.
5. Set the device's project-local OpenCode provider base URL to `http://192.168.1.9:11434/v1`, as in DEPLOYMENT.md. On the device, run scripts from the project checkout; they start their own logger and print their own anchor directory. Allow a few seconds between launches.

```powershell
# Windows device, separate terminals:
.\scripts\win\demo-benign.ps1 -Gateway 192.168.1.9
.\scripts\win\demo-attack-a.ps1 -Gateway 192.168.1.9
.\scripts\win\demo-lookalike.ps1 -Gateway 192.168.1.9
```

```sh
# macOS/Linux device, separate terminals:
sh scripts/demo-benign.sh 192.168.1.9
sh scripts/demo-attack-a.sh 192.168.1.9 600
sh scripts/demo-lookalike.sh 192.168.1.9 600
```

The scripts also include `demo-attack-b` and `demo-attack-c`. The logger reads the same anchor directory as its emulator and sends only expected-run metadata, never labels to the classifier. The benign script requires OpenCode already configured for the gateway; it does not write configuration. Each logger stops when its client exits.

## During the demo

An offline device remains visible while it has sessions in the selected range. A red link means a matching A, B or C alert is open in that range. The device panel counts unattributed sessions separately from named programs. The Unknown verdict describes the model's training range. Hover over a chart bar for the local window start and verdict counts, or over Tree score for the meaning of the percentages.

Say: “Each row groups one program on one device over a 60-second window. AnchorGate sees packet sizes and timing, not the contents. We wait for a window and capture rotation before a verdict appears.” Select the remote device, open an incident's More row and explain the isolation result, conformal set, feature contributions and packet timeline. Expected badges identify emulator windows; they do not hide alerts.

## Stop and fallback

Wait for `Recording ready to copy` before copying the single `.sqlite` file. If finalization fails, keep the `.sqlite`, `-wal` and `-shm` files together and replay only a stopped recording.

Stop the device scripts with Ctrl+C. On the gateway run `./scripts/win/demo-stop.ps1` to finish sanitization and stop the demo processes. In elevated PowerShell run `./scripts/win/demo-firewall-off.ps1`. The dashboard also supports the gateway alone. `./scripts/win/demo-solo.ps1 -Subnet '192.168.1.0/24' -InterfaceAlias 'Wi-Fi'` runs a local OpenCode task and A, B and L2 using the loopback path. If the hotspot is unavailable, use a trusted Ethernet LAN or test on the gateway alone. Remote expected badges require the device logger to run with `--anchors`.

Run `./scripts/win/ollama-hold.ps1 status` to see the current and expected versions, listener addresses, tray status, shortcut location and loaded model names. `on` checks the installed version against `docker/demo/ollama-version.txt`, holds the startup shortcut and runs the server on loopback. `on -Lan` binds the server to a network address. Existing firewall rules still decide who can connect. Both modes refuse a restart while client connections are established unless you pass `-Force`. After the review, `off` restores the startup shortcut and starts the tray app.

Solo and LAN startup warn if the running Ollama version differs from the expected version or if the tray app can update it. Keep the `demo-*.sqlite.ollama.json` sidecar with the database. It contains the server version at startup, or JSON `null` if the version could not be read. Test 2 also records that version in the run directory's `summary.json`.

### Solo from a Git worktree

Run from the worktree and point `-DataRoot` to the data folder that holds the shared `models/` directory.

```powershell
.\scripts\win\demo-solo.ps1 -Subnet '192.168.1.0/24' -InterfaceAlias 'Wi-Fi' -DataRoot 'C:\My_projects_1\AIML_Proj\data'
```

The launcher uses the main checkout's `.venv` when the worktree has none, and imports AnchorGate from the worktree's `src/`. The recording, captures, anchors and logs go under the worktree's `data/`. Solo mode uses only the gateway's own process log and starts no device logger. The default bundle is `models/stage-i-hosted-candidate.joblib` under `-DataRoot`. Set `ANCHORGATE_DEMO_MODEL` to an absolute or repository-relative bundle path to override it. Startup prints the selected file and the served `model_version`.

## Home LAN shift check (1 hour)

Use the setup above on the gateway. In four nebula terminals from its project root, substitute the gateway IP and run:

```sh
sh scripts/demo-attack-a.sh 192.168.1.9 3600
sh scripts/demo-attack-b.sh 192.168.1.9 3600
sh scripts/demo-attack-c.sh 192.168.1.9 3600
sh scripts/demo-lookalike.sh 192.168.1.9 3600
```

Record each printed anchor directory and `hostname`. After the clients finish, wait at least 75 seconds for capture rotation and detection. Copy their JSONL files to a new gateway directory `data/p5-shift-anchors` using your usual LAN transfer; do not overwrite files with the same name (rename each copied file if needed). On the gateway, record the database printed by demo-start and run:

```powershell
.\scripts\win\demo-stop.ps1
.\.venv\Scripts\anchorgate.exe verify-no-payload --pcap-dir data/pcap
.\.venv\Scripts\python.exe scripts/p5_lan_report.py --db 'data/demo-active/<printed-database>.sqlite' --device '<nebula-hostname>' --anchors data/p5-shift-anchors
```

The report labels only sessions overlapping copied anchors; other sessions remain unlabeled in this report. It uses the latest clock offset as an approximation. Compare per-class verdicts with the loopback evaluation in `results/p4/RESULTS.md`; do not retrain on the LAN data without a separate decision. Copy the report output and verifier result for review.

## Test 2 from one NetBird device

For the unattended overnight run, follow [TEST2.md](TEST2.md). The steps below are the manual version for one workload.

Use two consenting lab devices in the same NetBird network. In the examples, the Windows gateway is `100.100.10.3` and the remote device is `100.100.10.2`. Substitute their actual NetBird IPv4 addresses. Check that the gateway uses `ollama-hold.ps1 on -Lan` and that both models and the demo bundle are installed. Both gateway scripts resolve the route to the remote peer and check that the NetBird service identifies the selected adapter and peer.

First, in elevated PowerShell at the gateway checkout:

```powershell
.\scripts\win\demo-firewall-on.ps1 -PeerIP '100.100.10.2/32'
```

Then, in regular PowerShell in the same checkout:

```powershell
.\scripts\win\demo-start.ps1 -PeerIP '100.100.10.2' -NoBrowser
.\scripts\win\demo-check.ps1 -PeerIP '100.100.10.2'
```

For a worktree using another checkout's environment, pass `-Python <absolute-path-to-python.exe>` to start, check and stop. Set `ANCHORGATE_DEMO_MODEL` to the existing bundle's absolute path if the model is stored separately. Start uses the current worktree's `src`. Run the check before the remote workload and again if the gateway's adapters or peer addresses change.

On Linux, launch the emulator and its device logger together with the opt-in:

```sh
sh scripts/demo-device.sh A 100.100.10.3 600 --netbird-gateway 100.100.10.3
```

The logger sends ownership and expected-run metadata to TCP 8080. Ollama and the inert sink use TCP 11434 and 18080. The gateway captures only the pair's 11434/18080 IPv4 headers on its NetBird adapter. Local model checks use loopback. Verify remote connectivity from the authorized device during rehearsal.

Stop the remote workload, then run `demo-stop.ps1` on the gateway. The printed `data/collection/test2-netbird/<run-id>/` directory contains the recording database, pcap rotations, gateway process log and logs. Device process metadata lives in the recording database. Run `anchorgate verify-no-payload --pcap-dir data/collection/test2-netbird/<run-id>/pcap` after capture stops. Write any exported features under the same run directory. For manual extraction, include the gateway in `ANCHORGATE_AI_ENDPOINTS` as `100.100.10.3:11434`.

In elevated PowerShell in the same checkout, restore the firewall with `./scripts/win/demo-firewall-off.ps1 -NetBird`. Keep the local firewall backup until the script reports success. This collection is reserved for Test 2 evaluation.
