Agent: Codex
Date: 2026-12-07
Goal: Add daytime collection controls and serve-only-new before the next run.
What changed and why: collect.ps1 accepts independent redteam budget and role-weight overrides while preserving normal and overnight defaults; serve --only-new excludes startup pcaps from detection for its lifetime. Added PowerShell and Python tests and updated API/deployment docs. Pytest 47 passed.
Files touched: scripts/win/collect.ps1, supervision.ps1, src/anchorgate/api.py, cli.py, detect.py, tests/test_collection.py, docs/API.md, docs/DEPLOYMENT.md, .ai/handoff.md.
Open issues: User reports 258 overnight unlabeled local sessions and null supervisor exit codes. Do not investigate the existing data or alter the running collection until the user confirms the daytime run has started. Prompt 05 remains DRAFT.
Next step: Wait for user to start .\scripts\win\collect.ps1 -Minutes 480 -RoleWeights "A=0.6,B=0.3,C=0.1" -RedteamMinutesPerHour 50; then diagnose the overnight sessions and agent errors read-only, and fix summary exit codes without touching the running collection or changing labeling rules.
