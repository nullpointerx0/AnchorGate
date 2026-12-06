# Prompt 03: Process-based labels, host-mode sessions, source

Status: **FINAL** | Phase: P2 Labeled lab data

## PROMPT

```
1. Flow-to-process join: for each flow, find the proclog line where lport = flow client_port and
   rport = flow server_port, with ts within [flow start - 5 s, flow start + 2 s]; attach pid and
   process_name. Ignore server-side lines (lport = 11434 or 18080). Unmatched flows: process_name "unknown".
2. ANCHORGATE_SESSION_KEY = "ip" (default, gateway mode) or "process" (host mode). Process mode key =
   (process_name, pid, window); session_id "<process_name>:<pid>@<window_start>". Features unchanged.
   A process's sink upload flow (port 18080) belongs to that process's session.
3. Labels in host mode, in this order (see approved amendment below):
   a) match anchored flows directly by ports and time; assign label, actor and pid;
   b) else process_name in ANCHORGATE_BENIGN_PROCESSES (default: codex, codex.exe, opencode, opencode.exe,
      claude, claude.exe, node.exe, ollama.exe): label benign, tool = normalized name;
   c) else label "" (excluded from training).
   Gateway-mode labeling by IP must keep working.
4. New columns: `source` (CLI --source, e.g. laptop-pv), `tool`, `endpoint_kind` = "local" if the session's AI
   traffic only goes to ANCHORGATE_AI_ENDPOINTS, "hosted" if only to AI domains over TLS, "mixed" otherwise.
5. `anchorgate label` gains --proclog and prints counts per label, per tool, per endpoint_kind, and the
   unlabeled share.
6. Tests for the join (incl. ignoring server-side lines), session key, each labeling rule, endpoint_kind.
   Update DATA_SPEC, API, and a new ADR "host-sensor mode and process-keyed sessions".
Exit check 03 (= Gate 1): on a 20-minute capture with OpenCode or Codex using Ollama (qwen3:8b) plus
emulators A, B, C running, `anchorgate label` shows all four labels, tool names for benign, and unlabeled
share < 10%. Ask me to run it and give exact commands.
```

## Approved labeling amendment

For anchored lab programs, label captured flows directly from anchors when client_port equals anchor lport, server_port equals anchor rport, and the flow overlaps [ts_start - 1 s, ts_end + 1 s]. Assign anchor label, actor and pid; keep-alive flows can match any anchor within their span. Proclog is not required for these flows. Use proclog for non-anchored processes only (including codex, opencode, claude, node and ollama).
