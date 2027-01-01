# AGENTS.md

Read [CLAUDE.md](CLAUDE.md) before making changes. Follow section 5 for safety and section 7 for completion checks.

- Take work assigned by the user through the orchestrator. Read .ai/board.md, .ai/handoff.md if present, recent commits, and git status. Read the task log and branch diff before resuming another agent's work.
- Work in your assigned worktree and branch. Write there and append to your assigned git-ignored log under .ai/log/ in the main checkout. Leave other files outside the worktree alone, including C:/Users/PV/.codex. Only the orchestrator edits the board and merges.
- Commit locally after each step. Prefix commits with WIP: while tests fail. Never push, squash or rewrite history. Report files changed, test output, commit and outstanding checks.
- Stop and ask if the task is ambiguous, conflicts with the docs or needs a scope or design change. Before internet access, downloads, pip installs, admin actions, firewall changes or file deletion, check .ai/board.md for user approval. If approval is missing, stop and give the exact command. Loopback calls to local services need no network approval.
- Never use real malware, execute emulator commands, weaken the emulator guard, add decryption or commit data, pcaps, anchors, models, .venv or secrets. Use only the emulator targets in CLAUDE.md section 5.
- Use PowerShell and the main checkout's .venv Python on Windows. Set PYTHONPATH to your worktree's src and verify the import before checks. Use python -m anchorgate.cli.
- Use C:/Program Files/Wireshark/dumpcap.exe and select Wi-Fi or Adapter for loopback traffic capture by name for the Windows demo. Skip VPN interfaces except the explicitly opted-in Test 2 pair in docs/TEST2.md.
- Ollama runs locally on http://127.0.0.1:11434. Demo scripts pin qwen3:4b for the lab roles and for OpenCode in device mode. With no LLM_MODEL override, lab/clients.py randomly chooses qwen3:4b or qwen3:8b for A/B/C/L and defaults to qwen2.5:3b for benign.
