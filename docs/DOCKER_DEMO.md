# Docker demo: client devices and the gateway on one laptop

Status: the Docker demo passed its 2 January 2027 [live rehearsal](../results/docker-rehearsal/DOCKER_RUN.md) with candidate (b).

Containers stand in for the client laptops. One gateway container sits between them and everything else. The three-laptop mode (`demo-start.ps1`) still exists, with the old model; it has not been tested on Ollama 0.40.26 and is not a proven fallback. Solo mode (`demo-solo.ps1`) failed its live check (`results/docker-rehearsal/SOLO_RUN_2.md`) and is not a fallback for the review. Commands for the day: `docs/DEMO_RUN_SHEET.md`.

```
 lab network 172.30.0.0/24 (internal, IPv4 only)          wan bridge        Windows
 ┌───────────────┐
 │ opencode      │.11 ┐
 │ ollama-chat   │.12 │      ┌──────────────────────┐
 │ emulator-a    │.13 │      │ gateway 172.30.0.2   │  DNAT + NAT   ┌────────────────┐
 │ emulator-b    │.14 ├─────►│ capture (lab side)   │──────────────►│ Ollama :11434  │
 │ emulator-c    │.15 │      │ sink :18080          │               └────────────────┘
 │ lookalike-l2  │.16 │      │ serve :8080          │──► 127.0.0.1:8080 (dashboard)
 │ claude-code   │.17 ┘      └──────────────────────┘──► Claude hosts (opt-in)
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
| Model bundle | Defaults to `data/models/docker-candidate-b.joblib`, mounted read-only in the gateway |
| Recording | gateway volume `/data` contains `demo-<time>.sqlite`, `pcap/`, `proclog/` (empty), logs and `run.json` |
| Kept copy | after stop, copied to a new folder `data/docker-demo/<run-id>/` |

## Choosing the model

Set `ANCHORGATE_DEMO_MODEL` before running `docker-demo.ps1 start` to rehearse with a different bundle. Use an absolute path or a path relative to the repository root. With the variable unset, the launcher uses `models/docker-candidate-b.joblib` under `-DataRoot` (or under the checkout's `data/` by default). Start prints the selected file and the gateway's `model_version`. Status reports the running version.

To switch back to model version `stage-i-hosted-1796921491`, set this before starting:

```powershell
$env:ANCHORGATE_DEMO_MODEL='C:\My_projects_1\AIML_Proj\data\models\stage-i-hosted-candidate.joblib'
```

Run `Remove-Item Env:ANCHORGATE_DEMO_MODEL` to restore the Docker default.

The overnight recorder and feasibility comparison use the pinned `stage-i-hosted-candidate.joblib` bundle by default.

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

## Claude Code (optional)

Use `docker-compose.claude.yml` over `docker-compose.demo.yml` to add the `claude-code` device at `172.30.0.17`. The image builds on the demo client, includes the small invented `stats.py` project and checks the SHA-256 of Claude Code `2.1.348` against Anthropic's release manifest. `DISABLE_AUTOUPDATER=1` disables background updates, `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1` suppresses optional traffic, and `ENABLE_CLAUDEAI_MCP_SERVERS=false` disables account connectors. [Binary integrity](https://code.claude.com/docs/en/setup#binary-integrity-and-code-signing), [environment variables](https://code.claude.com/docs/en/env-vars).

- `api.anthropic.com` maps to `172.30.0.21` and `platform.claude.com` to `172.30.0.22`. The gateway accepts TCP 443 on these aliases only from `172.30.0.17`. It verifies that the visible ClientHello SNI matches the alias before opening an upstream TCP connection and leaves TLS end to end. Each minute the gateway re-resolves the two names and checks their public IPv4 destinations. An alias with no reachable destination stays closed and its reason is logged. The TLS relay can see SNI. HTTP host and path remain encrypted, including on a shared upstream address.
- The client can post metadata to the gateway API on `172.30.0.2:8080`. Its access to the gateway's Ollama and sink ports is blocked. The isolated lab network supplies no default route, IPv6 is disabled, and the Claude client uses static host entries with no external DNS forwarding.
- `demo-claude_*.pcap` files contain TCP headers and the first ClientHello record prefix allowed by the hosted sanitizer. Raw frames stay in memory and both streams publish complete files on the same 60-second clock boundaries. The existing `demo-ipv4_*.pcap` files continue to hold only headers. Run `verify-no-payload` on the whole `pcap/` directory.
- Both device attribution modes accept 443 only for `ANCHORGATE_EXTRA_DEVICE_GATEWAYS`, which the override sets on the gateway and the Claude device. The dashboard displays the program `claude`, the device `claude-code`, and the observed server names in the provider field. The default Compose file uses no 443 capture or forwarding.

### First sign-in on 2 January

Run these in PowerShell at the repository root. `-DataRoot` is the folder that holds `models/`; leave it out when that is the checkout's own `data/`. The launcher adds `docker-compose.claude.yml`, and `-ClaudeCode` is needed on every action.

1. Build (needs internet; can be done in advance):

   ```powershell
   .\scripts\win\docker-demo.ps1 build -ClaudeCode
   ```

2. Start. This creates the volume `anchorgate-demo-claude-login` if it is missing and prints the command that opens Claude Code:

   ```powershell
   .\scripts\win\docker-demo.ps1 start -ClaudeCode -DataRoot C:\My_projects_1\AIML_Proj\data
   docker logs gateway
   ```

   Look for `:443 ready` for each host. The dashboard stays available at `http://127.0.0.1:8080` if either host is closed.

3. Log in, from a private interactive terminal: `docker exec -it claude-code claude auth login`. If Claude directs you to `/login`, run `docker exec -it claude-code claude` and enter `/login`. Open the displayed URL in the laptop browser, sign in there and paste the one-time code into the container when prompted. Keep the URL and code out of logs and recordings. [Authentication](https://code.claude.com/docs/en/authentication#log-in-to-claude-code), [CLI commands](https://code.claude.com/docs/en/cli-reference).
4. Check: start a sample session with `docker exec -it claude-code claude` and ask about `stats.py`. Look for `claude-code` and `claude` on the dashboard after the next capture rotation and watcher poll. Authentication and model requests may appear in different windows. `.\scripts\win\docker-demo.ps1 status -ClaudeCode` counts the sessions per device.
5. Stop, so the gateway recording and the `device-log`/`anchors` folders are archived:

   ```powershell
   .\scripts\win\docker-demo.ps1 stop -ClaudeCode -DataRoot C:\My_projects_1\AIML_Proj\data
   ```

   Add `-Recording` to all actions to include L1 and L3. `stop` without `-ClaudeCode` refuses while a `claude-code` container exists. The login volume is mounted only at `/home/agent/.claude` in `claude-code`. It is not archived, and `down --volumes` keeps it. Removing it by hand (`docker volume rm anchorgate-demo-claude-login`) erases the saved credentials and other Claude configuration.

If the relay process exits unexpectedly, the gateway logs one error, records `claude_gateway_exit_status` in `run.json` and carries on: only Claude Code stops working, and capture, sink, scoring and the dashboard keep running. A failed Claude capture still fails the gateway, like any other capture.

To `rebuild` an archive that holds Claude traffic, set `ANCHORGATE_EXTRA_DEVICE_GATEWAYS=172.30.0.21,172.30.0.22` and `ANCHORGATE_AI_ENDPOINTS=172.30.0.2:11434`. Name the captures, because the recording's own `/data/pcap` paths do not exist outside the container, and allow the missing host process log. PowerShell does not expand `*.pcap` for `python`, so list the files:

```powershell
$a = '<archive folder>'
python -m anchorgate.cli rebuild --model <model.joblib> --out <new folder> --proclog "$a\proclog" --recording (Get-Item "$a\demo-*.sqlite").FullName --pcap (Get-ChildItem "$a\pcap\*.pcap").FullName --allow-missing-streams
```

Anthropic documents `claude.com` and `claude.ai` for browser sign-in. The browser can additionally need `sso.claude.com`, `hcaptcha.com`, `*.hcaptcha.com` or `challenges.cloudflare.com`. The CLI exchanges and refreshes credentials at `platform.claude.com`. The first real sign-in is pending. If it reports a blocked CLI hostname, record the hostname alone for review. [Network access requirements](https://code.claude.com/docs/en/network-config#network-access-requirements).

For a local rehearsal with the built images and Ollama already running, set `ANCHORGATE_DEMO_MODEL_FILE` and run `python tests/docker_claude_smoke.py` with the worktree's `src` on `PYTHONPATH`. It owns `anchorgate-demo` for the run and uses a throwaway certificate and a separate test volume.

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
