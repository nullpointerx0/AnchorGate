# AGENTS.md

All agent instructions live in [CLAUDE.md](CLAUDE.md). Read it before making any change.

The most important points:

0. This week, work comes from `prompts/` (one prompt at a time) and the plan is `docs/WEEK_PLAN.md`. End every task with the report the prompt asks for.

1. Pick tasks from `docs/TASKS.md`; read each task's "Read first" docs.
2. Follow the hard safety rules in CLAUDE.md section 5: no real malware, emulators never execute anything and only reach `*.test` hosts, no decryption, no secrets in the repo.
3. `python -m pytest -q` must pass, and the docs must be updated (CLAUDE.md section 7) before a task counts as done.

## Session protocol

- Environment: Windows PowerShell; repository `C:\My_projects_1\AIML_Proj`; virtual environment `.venv`. Run without a sandbox and with approval disabled. Write only inside the repository; never touch files outside it (including `C:\Users\PV\.codex`). Never push. Traffic to 127.0.0.1 or localhost (including Ollama, the sink and the local API) is not a network action and requires no approval. Before internet access, downloads, pip installs or admin actions, stop and give the user the exact command.
- `dumpcap` is `C:\Program Files\Wireshark\dumpcap.exe`. Select capture interfaces by name: `Wi-Fi` or `Adapter for loopback traffic capture` (`\Device\NPF_Loopback`). Ignore VPN interfaces (`wt0` / NetBird, Tailscale, Twingate).
- Ollama is at `http://127.0.0.1:11434`; use `qwen2.5:3b` for emulators and quick tests, `qwen3:8b` for benign agents, or `qwen3:4b` if too slow.
- Work one phase at a time, only when authorized by a GO command. P1 maps to prompt 01; P2 to 02 and 03; P3 to 04 and 05; P4 to 06 and 07.
- At each phase end, stop, post the phase report, and wait; do not start the next phase until the user replies.
- `GO P1` authorizes one phase; `GO P2-P3` authorizes several in order, with a report after each. `CONTINUE` moves to the next authorized phase; ask if none is authorized. `REVIEW` stops work for review. `FIX: <text>` requests a change in the current phase, followed by checks and another report.
- Stop immediately and ask numbered questions with recommended defaults when an exit check fails or cannot be verified; a prompt is DRAFT (ask: "Prompt NN is DRAFT; has Claude finalized it?"); network or admin access is needed (give the exact command); a human action is needed (give the command, duration, and output to paste); or the prompt is ambiguous, conflicts with docs, or requires a scope or design change. These stops apply even when multiple phases are authorized.
- Never weaken the emulator safety guard, add decryption, or commit data, pcaps, models, `.venv`, or secrets. Never push.
- Commit locally at the end of each phase as `P<n>: <short summary>`. Do not squash or rewrite history.
- Phase report: prompts done; files changed; pytest summary; exit check PASS / FAIL / NEEDS HUMAN with command output evidence; commit hash and message; open questions / doubts; waiting for GO / CONTINUE / FIX.
