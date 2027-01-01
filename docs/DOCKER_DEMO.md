# Docker demo: client devices and the gateway on one laptop

Status: parts marked **F** are built and tested (`results/docker-demo/FEASIBILITY.md`, 1 January 2027). Everything else waits for the user's go.

Containers stand in for the client laptops. One gateway container sits between them and everything else. Solo mode (`demo-solo.ps1`) and the three-laptop mode (`demo-start.ps1`) remain available as fallbacks.

```
 lab network 172.30.0.0/24 (internal, IPv4 only)          wan bridge        Windows
 ┌───────────────┐
 │ opencode      │.11 ┐
 │ ollama-chat   │.12 │      ┌──────────────────────┐
 │ emulator-a    │.13 │      │ gateway 172.30.0.2   │  DNAT + NAT   ┌────────────────┐
 │ emulator-b    │.14 ├─────►│ capture (lab side)   │──────────────►│ Ollama :11434  │
 │ emulator-c    │.15 │      │ sink :18080          │               └────────────────┘
 │ lookalike-l2  │.16 │      │ serve :8080          │──► 127.0.0.1:8080 (dashboard)
 │ claude-code   │.17 ┘      └──────────────────────┘──► Claude hosts only (later)
 └───────────────┘
```

## Fixed contract

| Item | Value |
|---|---|
| Compose file, project | `docker-compose.demo.yml`, `anchorgate-demo` (the older mock lab `docker-compose.yml` is untouched) |
| Lab network | `172.30.0.0/24`, `internal: true`, IPv6 off, no bridge address for the host |
| Gateway on the lab | `172.30.0.2`: 11434 (Ollama, by DNAT), 18080 (sink), 8080 (device log and time) |
| Service, container and device name | the names in the diagram, plus `lookalike-l1` at `172.30.0.18` and `lookalike-l3` at `172.30.0.19` in the `recording` profile |
| Base | `python:3.13.17-slim-bookworm` with the exact package versions of the laptop's `.venv`, because the model bundle is a pickle |
| Model bundle | `data/models/stage-i-hosted-candidate.joblib`, one file, mounted read-only in the gateway |
| Recording | gateway volume `/data` contains `demo-<time>.sqlite`, `pcap/`, `proclog/` (empty), logs and `run.json` |
| Kept copy | after stop, copied to a new folder `data/docker-demo/<run-id>/` |

## Decisions

1. **Clients address the gateway, not the host (F).** They use `http://172.30.0.2:11434`. The emulator guard `validate_demo_target` already accepts exactly this: a private address on a directly connected subnet. It is not changed. The device logger keeps connections whose remote address is the gateway, so it also works as it is.
2. **Gateway forwarding (F).** DNAT sends lab-side TCP 11434 to the address `host.docker.internal` has at startup. The IPv4 and IPv6 filter chains default to DROP. Forwarding allows that one destination and its replies. The clients have no default route. The healthcheck enters the same DNAT chain through the gateway's local OUTPUT hook and uses the same WAN connection to reach Ollama.
3. **Capture on the lab interface (F).** The capture socket sees packets before DNAT and after the reverse translation, so each client keeps its own IP and the server is always the gateway. The existing Linux capture keeps 96 bytes of every packet, which includes plaintext Ollama HTTP. The demo needs a header-only mode instead: IPv4 TCP on 11434 and 18080 only, cut at the end of the TCP header, in `demo-ipv4_*.pcap` files. The existing reader and `verify-no-payload` already treat files with that name as payload-free, and fail otherwise. Files rotate every 60 s on the minute and appear only when complete.
4. **Serve and sink run in the gateway container (F).** The device API refuses a report whose sender differs from the device IP. NAT to a server on Windows would break that check.
5. **Port 8080 is an exception to "only Ollama and the sink".** The device logger needs it, so every client can also open the dashboard API. It contains metadata only. There is no authentication, as in the three-laptop mode.
6. **Dashboard (F).** Published as `127.0.0.1:8080:8080`. Solo mode uses the same port, so only one mode runs at a time.
7. **Program names (F).** In each client the device logger is the main process and runs as the same user as `docker exec`, so a command typed live gets its name. It uses `legacy` attribution, as the demo does. `ANCHORGATE_AI_ENDPOINTS=172.30.0.2:11434` is set for serve, so a session whose program was missed still shows as `unknown`.
8. **Feasibility records `both` attributions (F).** Live verdicts still use `legacy`. The recording can then be scored both ways without a second run.
9. **Client hardening (F).** Non-root user, all capabilities dropped, `no-new-privileges`, no published ports, no Docker socket, no host folders, memory and process limits. IPv6 is disabled by sysctl. The bridge lets clients address each other; nothing listens in them except Docker's DNS stub.
10. **Idle start (F).** Every client only logs until a command is run:

    ```
    docker exec -it emulator-a demo-run 600
    docker exec -it lookalike-l2 demo-run 600
    docker exec -it ollama-chat ollama run qwen3:4b
    docker exec -it opencode opencode
    ```

    `demo-run` accepts only a number of seconds. The role is fixed per container. Stopping the command stops the traffic.

## How containers reach Ollama

Ollama stays on Windows. Docker Desktop forwards `host.docker.internal` to the Windows host through its own process. Checked on 1 January 2027: a container read `/api/version` with no firewall change. The `Block-Ollama-LAN` rule stays as it is.

Docker Desktop ends the client's TCP connection and opens a new one on Windows. It can merge or split the streamed reply, so packet counts and burst timing may differ from the solo recording. The feasibility test measures this.

The expected server version through the 5 January review is in `docker/demo/ollama-version.txt`. Use `./scripts/win/ollama-hold.ps1 status` to check the running version, listener, tray and models. The normal Docker demo uses the loopback hold. The Docker start command warns if the version differs or the tray app is running and can update Ollama.

`run.json` records `ollama_version_start` and `ollama_version_stop` from the Windows server. A failed read is saved as JSON `null`. The gateway logs a warning when both versions are known and differ.

## Recording profile

Use `./scripts/win/docker-demo.ps1 start -Recording` to include the two additional benign look-alike services. Use `-Recording` with `status` and `stop` so the script reports their session counts and archives their anchors and device logs. The default profile starts six clients.

```powershell
docker exec -it lookalike-l1 demo-run 600
docker exec -it lookalike-l3 demo-run 600
```

L1, L2 and L3 use their own default lab-client settings, including model selection. Have both `qwen3:4b` and `qwen3:8b` installed when running them.

## Claude Code (after feasibility)

- **Login.** Own named volume, `CLAUDE_CONFIG_DIR` pointing into it. The user logs in once inside the container by opening the printed URL in the laptop browser and pasting the code back. Nothing is copied or mounted from the laptop. Nothing goes into the image, git or logs. Removing the volume removes the login.
- **Hosts.** Anthropic's network page lists `api.anthropic.com` and `platform.claude.com` for use, and `claude.ai` and `claude.com` for login in the browser. The container gets the first two only, unless a login test shows it needs more. `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1` and `DISABLE_AUTOUPDATER=1` turn off telemetry and updates.
- **Enforcing it.** Each allowed host gets its own extra gateway address on the lab network (`172.30.0.21`, `.22`) through `extra_hosts`. The gateway forwards TCP 443 from `172.30.0.17` at those addresses to the real host, which it looks up itself and refreshes. Any other name does not resolve and any other address has no route. Nothing is decrypted and the client-side capture still sees the SNI. Limit: a front-end address can serve other sites of the same provider.
- **Capture.** TCP 443 goes through the existing raw folder and `sanitize --watch`, which keeps only the ClientHello. The raw folder is a tmpfs.
- **Change needed first.** The device logger and its API accept only ports 11434 and 18080, so Claude Code sessions would have no program name. Adding 443 for these gateway addresses is a code change to approve with step 4.
- **Sample project.** A small invented project inside the image.

## Without internet

Images are built beforehand. Ollama, the gateway, the dashboard and all clients except `claude-code` use only the laptop. OpenCode's update, model-list and language-server downloads are disabled as in `demo-device.ps1`. To be proven in the feasibility test: clients have no internet at all there, so a completed OpenCode task is the proof.

## Checks before any verdict is trusted

1. From a client these fail: a public IP on 443, the host's Ollama address directly, any IPv6 route, an external DNS name.
2. `verify-no-payload` passes on a short capture.
3. The same solo captures, scored on Windows and in the gateway container with the same model, give identical decisions and outlier scores. Without this, a shift could come from library versions.
4. The solo recording was scored live with an older model (`p5-lightgbm-demo-1796749444`). Comparisons use it rescored with the current demo model, and show the stored verdicts beside that.

## Known differences from the solo recording

- Solo has named sessions for A (16), B (15) and L2 (15). It has none for C, OpenCode or plain prompts.
- Solo ran A, B and L2 together. The feasibility test runs one client at a time, so Ollama answers faster.
- Solo sampled program names every 0.25 s on Windows. A device logger samples every 1 s, so it misses more of B's short uploads. This is the same as in the three-laptop mode.

## Overnight recording

Run these commands from a checkout with the recording profile. Build the demo images beforehand and leave Ollama 0.40.26 serving `qwen3:4b`. The laptop needs at least 20 GB of free space. Start with the demo stack down and use a laptop on mains power.

```powershell
.\scripts\win\docker-overnight.ps1 dryrun
.\scripts\win\docker-overnight.ps1 status
.\scripts\win\docker-overnight.ps1 check -Folder '<path to the finished dryrun folder>'
.\scripts\win\docker-overnight.ps1 start
.\scripts\win\docker-overnight.ps1 stop
```

The dry run takes about 15 minutes. The full run schedules six cycles of eight ten-minute client slots, plus startup, pauses and archiving. The worker runs detached and requests that Windows stay awake. Use `-HardEnd` with an ISO 8601 timestamp and UTC offset to set the deadline. The default is nine hours after launch, or 30 minutes for a dry run. The worker skips cycles that cannot fit. `stop` interrupts the current client and asks the worker to archive the current cycle.

The worker writes to `<DataRoot>/docker-demo/overnight-<UTC stamp>/` or `dryrun-<UTC stamp>/`. `plan.json` records the fixed seed and the client order. `runs.jsonl` records slot outcomes, prompt and task IDs, and the label check for each completed run. `cycles.json` records cycle verification. `status.json` tracks progress and `STATUS.md` summarizes the outcome. Failed stack operations preserve available evidence in `cycle-NN-failed`. Dry runs carry the `never_train` marker.

Each cycle records both attribution samplers and uses legacy attribution for live verdicts. Offline replay compares the legacy session metadata and packet timelines with the archive. The labeler uses overlapping device anchors, whole-window `python3` run matches with a five-second end grace, and device and program matches for OpenCode and plain prompts. It includes sessions during the run whose label is empty. A counted cycle needs a verified archive and at least six successful runs with the expected label. The `check` command requires a clean result for all eight clients per planned cycle, checks header-only captures and scans stored files for built-in prompts or tasks.

The overnight command uses `docker-compose.demo.yml` with the `recording` profile. The separate Claude Compose file and login volume are outside its scope. The runner refuses to begin when the demo project already has containers or an earlier recording volume.
