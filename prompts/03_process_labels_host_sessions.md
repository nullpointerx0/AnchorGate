# Prompt 03: Process-based labels, host-mode sessions, source column

Status: **DRAFT** | Phase: P2 Labeled lab data 

## PROMPT

```
Read AGENTS.md, CLAUDE.md, docs/WEEK_PLAN.md, docs/DATA_SPEC.md first.
Goal: on one host, sessions are grouped by client PROCESS, labels come from the process log
and emulator anchors, and every session carries a `source`.

Tasks:
1. Flow-to-process join: for each flow, find the proclog line with the same local port (lport) and
   remote port whose ts is within [flow start - 5 s, flow start + 2 s]; attach pid and process_name.
   Unmatched flows get process_name "unknown".
2. Host-mode sessions: new setting ANCHORGATE_SESSION_KEY = "ip" (default, gateway mode) or
   "process" (host mode). In process mode the session key is (process_name, pid, window).
   session_id becomes "<process_name>:<pid>@<window_start>". Features unchanged.
3. Labels in host mode:
   - If the pid appears in an emulator anchor file in the window: label = that anchor's label (A/B/C).
   - Else if process_name is in a benign allow-list (config ANCHORGATE_BENIGN_PROCESSES, default
     "codex,codex.exe,opencode,opencode.exe,claude,claude.exe,node.exe,python.exe(lab-benign)")
     label = benign, and record `tool` = normalized tool name.
   - Else label "" (excluded from training, kept for inspection).
   Keep gateway-mode labeling (by IP) working.
4. Add a `source` column to sessions (CLI flag `--source`, e.g. laptop-pv, laptop-t2, ant, mafllm,
   hosted) and a `tool` column. Hosted vs local: a session is "hosted" if any of its traffic goes to
   a TLS AI domain, "local" if only to ANCHORGATE_AI_ENDPOINTS; store as column `endpoint_kind`.
5. `anchorgate label` gains `--proclog data/proclog` and prints per-class, per-tool, per-endpoint_kind
   counts plus the unlabeled share.
6. Tests for the join, the session key and each labeling rule. Update DATA_SPEC, API docs, DECISIONS
   (new ADR: host-sensor mode and process-keyed sessions).

Done when: pytest passes; on a 20-minute LOQ capture with OpenCode on Ollama plus emulators A, B, C,
`anchorgate label` shows all four classes, tool names for benign, and unlabeled share < 10%.
Reply with: files changed, pytest output, the label command output.
```
