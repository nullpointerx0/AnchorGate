Agent: Codex
Date: 2026-12-06
Goal: Make P3 collection resilient and prepare weighted overnight settings.
What changed and why: Ignore root progress.md without touching it. Collection retries agent up to five times and other stopped workers while capture continues, with per-attempt logs and exit/restart summaries. Overnight uses 45 minutes/hour, max parallel 2, weighted A/B/C 0.4/0.4/0.2 and unchanged emulator parameter ranges/models. Agent task model is randomized between local qwen3:4b and qwen3:8b; rewrote 40 tasks against real Python files. Pytest 44 passed.
Files touched: .gitignore, scripts/win/collect.ps1 and supervision.ps1, src/anchorgate/agent_runner.py, cli.py, redteam.py, tasks/agent_tasks.txt, tests/test_collection.py, docs/API.md, DATA_SPEC.md, DECISIONS.md, DEPLOYMENT.md, TASKS.md and this handoff.
Open issues: Real 30-minute collection and 10-minute live P3 exit checks have not passed; supervisor failure recovery was verified by offline PowerShell simulation. Prompt 05 remains DRAFT. data/agentwork/opencode.json already includes qwen3:4b.
Next step: User may run .\scripts\win\collect.ps1 -Minutes 480 -Overnight with Wi-Fi connected and review its summary and per-attempt logs; perform prompt 04 human exit checks before proceeding to prompt 05.
