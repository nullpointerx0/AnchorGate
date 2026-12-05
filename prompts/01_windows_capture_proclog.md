# Prompt 01: Windows host sensor (capture, process log, Ollama endpoint)

Status: **FINAL** | Phase: P1 Sensor works | Owner: Pranav

## PROMPT

```
Read AGENTS.md, CLAUDE.md, docs/WEEK_PLAN.md, docs/DATA_SPEC.md and docs/ARCHITECTURE.md first.
Context: this week AnchorGate runs on a Windows laptop as a HOST SENSOR (not a gateway).
Agents (Codex, OpenCode, Claude Code) run natively on Windows. Local models use Ollama on
127.0.0.1:11434 over plain HTTP. Hosted agents use TLS on port 443.

Tasks:
1. Make the project install and pass `python -m pytest -q` on native Windows (Python 3.11-3.13 (we use 3.13) venv).
   pyroute2 and AF_PACKET are Linux-only: make those imports lazy/optional so Windows works.
   Keep Linux behaviour unchanged. Mark Linux-only tests with a skip on Windows.
2. Add scripts/win/capture.ps1: runs Wireshark's dumpcap with a ring buffer (-b duration:60),
   classic pcap output (-F pcap), into data/pcap/, on two interfaces: the active Wi-Fi/Ethernet
   adapter and the Npcap loopback adapter. Parameters pick the interfaces (print `dumpcap -D` if
   none given). Write one file series per interface with the interface name in the filename.
   Stop cleanly on Ctrl+C.
3. features/flows.py must read Npcap loopback captures (linktype NULL/LOOP, 4-byte header) as well
   as Ethernet. Add a test that builds a NULL-linktype pcap.
4. Plain-HTTP AI endpoints: add config ANCHORGATE_AI_ENDPOINTS (default "127.0.0.1:11434,::1:11434").
   Flows to these count as AI traffic even with no SNI, and port 11434 is a service port. Tests.
5. Add `anchorgate proclog --out data/proclog`: every 1 s, use psutil.net_connections(kind="tcp")
   to append JSONL lines {ts, pid, process_name, laddr, lport, raddr, rport, status} for TCP
   connections not seen in the previous poll. One file per hour. Add psutil to requirements/base.txt
   and pyproject. Document the format in docs/DATA_SPEC.md (new section "Process log").
6. Update docs/API.md (CLI) and docs/DEPLOYMENT.md (new section "Windows host sensor") with exact
   PowerShell commands.

Do not change the emulator safety guard (Lab._guard) or its test.

Done when:
- pytest passes on Windows.
- A 2-minute run of capture.ps1 + `anchorgate proclog` while I chat with Ollama
  (`ollama run <model>`) produces pcaps where
  `anchorgate extract --pcap-dir data/pcap --out data/sessions.csv` reports sessions for
  127.0.0.1:11434, and data/proclog shows the client process name for those connections.

Reply with: files changed, pytest output, the extract output, and 5 sample proclog lines.
```

## Approved P1 capture decision

Loopback uses separate DLT_NULL IPv4 and IPv6 captures, filters `ip and tcp port 11434` and `ip6 and tcp port 11434`, with snap lengths 38 and 58 respectively. Parse the captured TCP header prefix for metadata and verify each loopback frame using `anchorgate verify-no-payload`. Wi-Fi uses TCP port 443, snap length 2048, and raw files are sanitized after closure, preserving TLS handshakes and headers only for other packets. Extract only from `data/pcap`, never its `raw` subdirectory. See ADR-010. The exit check additionally requires verification PASS.
