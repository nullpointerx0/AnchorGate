# Docker demo: client devices and the gateway on one laptop

Status: parts marked **F** are built and tested (`results/docker-demo/FEASIBILITY.md`, 1 January 2027). Everything else waits for the user's go.

Containers stand in for the client laptops. One gateway container sits between them and everything else. Solo mode (`demo-solo.ps1`) and the three-laptop mode (`demo-start.ps1`) are unchanged and remain the fallbacks.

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
| Service, container and device name | the names in the diagram; `hostname:` sets the dashboard name |
| Base | `python:3.13.17-slim-bookworm` with the exact package versions of the laptop's `.venv`, because the model bundle is a pickle |
| Model bundle | `data/models/stage-i-hosted-candidate.joblib`, one file, mounted read-only in the gateway |
| Recording | named volume `/data` in the gateway: `demo-<time>.sqlite`, `pcap/`, `proclog/` (empty), logs |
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

## Claude Code (after feasibility)

Use `docker-compose.claude.yml` over `docker-compose.demo.yml` to add the `claude-code` device at `172.30.0.17`. The image builds on the demo client, includes the small invented `stats.py` project and checks the SHA-256 of Claude Code `2.1.348` against Anthropic's release manifest. `DISABLE_AUTOUPDATER=1` disables background updates, `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1` suppresses optional traffic, and `ENABLE_CLAUDEAI_MCP_SERVERS=false` disables account connectors. [Binary integrity](https://code.claude.com/docs/en/setup#binary-integrity-and-code-signing), [environment variables](https://code.claude.com/docs/en/env-vars).

- `api.anthropic.com` maps to `172.30.0.21` and `platform.claude.com` to `172.30.0.22`. The gateway accepts TCP 443 on these aliases only from `172.30.0.17`. It verifies that the visible ClientHello SNI matches the alias before opening an upstream TCP connection and leaves TLS end to end. Each minute the gateway re-resolves the two names and checks their public IPv4 destinations. An alias with no reachable destination stays closed and its reason is logged. The TLS relay can see SNI. HTTP host and path remain encrypted, including on a shared upstream address.
- The client can post metadata to the gateway API on `172.30.0.2:8080`. Its access to the gateway's Ollama and sink ports is blocked. The isolated lab network supplies no default route, IPv6 is disabled, and the Claude client uses static host entries with no external DNS forwarding.
- `demo-claude_*.pcap` files contain TCP headers and the first ClientHello record prefix allowed by the hosted sanitizer. Raw frames stay in memory and both streams publish complete files on the same 60-second clock boundaries. The existing `demo-ipv4_*.pcap` files continue to hold only headers. Run `verify-no-payload` on the whole `pcap/` directory.
- Both device attribution modes accept 443 only for `ANCHORGATE_EXTRA_DEVICE_GATEWAYS`, which the override sets on the gateway and the Claude device. The dashboard displays the program `claude`, the device `claude-code`, and the observed server names in the provider field. The default Compose file uses no 443 capture or forwarding.

### First sign-in on 2 January

1. In PowerShell at the repository root, point to the existing model and start the override. The `build` step needs internet access and can be done in advance. `volume create` is safe to repeat.

   ```powershell
   $env:ANCHORGATE_DEMO_MODEL_FILE = (Resolve-Path 'data/models/stage-i-hosted-candidate.joblib').Path
   docker volume create anchorgate-demo-claude-login
   docker compose -p anchorgate-demo -f docker-compose.demo.yml -f docker-compose.claude.yml build
   docker compose -p anchorgate-demo -f docker-compose.demo.yml -f docker-compose.claude.yml up -d --no-build --wait
   docker compose -p anchorgate-demo -f docker-compose.demo.yml -f docker-compose.claude.yml logs gateway
   ```

   Look for `:443 ready` for each host. The standard dashboard stays available at `http://127.0.0.1:8080` if either host is closed.

2. From a private interactive terminal, run `docker exec -it claude-code claude auth login`. If Claude directs you to `/login`, run `docker exec -it claude-code claude` and enter `/login`. Open the displayed URL in the laptop browser. Sign in there and paste the one-time code into the interactive container when prompted. Keep the URL and code out of logs and recordings. [Authentication](https://code.claude.com/docs/en/authentication#log-in-to-claude-code), [CLI commands](https://code.claude.com/docs/en/cli-reference).
3. Start a sample session with `docker exec -it claude-code claude` and ask about `stats.py`. Look for `claude-code` and `claude` on the dashboard after the next capture rotation and watcher poll. Authentication and model requests may appear in different windows.
4. After launcher integration, stop with `.\scripts\win\docker-demo.ps1 stop -ClaudeCode` so it archives the gateway recording and `device-log`/`anchors` folders. The external volume `anchorgate-demo-claude-login` is mounted only at `/home/agent/.claude` in `claude-code`. It survives `down --volumes`. After stopping, `docker volume rm anchorgate-demo-claude-login` erases the saved credentials and other Claude configuration in the volume.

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
