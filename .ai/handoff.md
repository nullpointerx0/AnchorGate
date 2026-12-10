# Handoff

- Agent: Codex; Date: 2026-12-10.
- Goal: Stage F break-glass package in `data/stage-f-worktree`, branch `stage-f-breakglass`.
- Changed: recording and offline replay scripts, package manifest/checksums, feature re-extraction/model table, raw recovery watcher and raw warning, tests and docs. No detection or model changes.
- Verification: 116 tests passed; PowerShell syntax parsed. A preliminary synthetic package run with Wi-Fi still enabled passed checks and replayed in 7.8s. An incomplete synthetic package failed full-demo completeness checks as intended. qwen3:4b is teammate A model.
- Open issues: requested actual test with both Wi-Fi adapters off, Ollama stopped and no capture needs user action; the real 20-minute recording needs user input tonight. Hardware crash recovery and full-capture under-three-minute runtime are unverified. No main merge until the offline test is checked.
- Next step: after user confirms offline, run `scripts/win/break-glass.ps1` against the synthetic zip in this worktree with PYTHONPATH set to this worktree src; verify no capture/Ollama, report actual output and runtime, then merge if acceptable. Do not push or commit data; preserve untracked docs/design/.
