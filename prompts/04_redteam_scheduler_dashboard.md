# Prompt 04: Red-team scheduler and live dashboard

Status: **FINAL** | Phase: P3 Data and live system

## PROMPT

```
1. Randomized emulator runs. `anchorgate redteam --minutes-per-hour 20 --max-parallel 2 --runs-log data/runs.jsonl`:
   starts emulator runs (role A/B/C chosen round-robin with shuffling) for random 3-10 minute durations.
   Each run draws its own parameters and writes them to data/runs.jsonl with run_id, role, pid, start, end:
   - A: poll interval log-uniform 10-300 s; jitter 0-0.7; result probability 0.1-0.5; result size 100-3000 hex chars.
   - B: cycle 30-300 s; prompt 500-3000 chars; upload 5-200 KB; streaming on/off.
   - C: gap between calls 0.5-5 s; jitter 0-0.5; calls per burst 2-8; chunk 100-1000 base64 chars.
   - model: qwen2.5:3b or qwen3:4b (random per run).
   Parameters are passed to lab-client via CLI flags (add them). Safety guard unchanged. Ctrl+C stops all
   children cleanly. Tests for the budget logic and parameter ranges.
2. Real-agent runner. First run `opencode --help` / `opencode run --help` and confirm a non-interactive mode
   exists (if not, STOP and ask). Then `anchorgate agent-runner --tool opencode --model ollama/qwen3:8b
   --tasks tasks/agent_tasks.txt --workdir ..\AIML_Proj_agentwork`:
   - creates/uses a git worktree at --workdir (never runs the agent in the main repo);
   - runs tasks one by one (non-interactive), random idle 10-120 s between tasks;
   - after each task resets the worktree only (git -C <workdir> checkout -- . and clean -fd);
   - logs each task (tool, model, task id, start, end, exit code) to data/runs.jsonl.
   Write tasks/agent_tasks.txt with 40 varied, realistic coding tasks on this repo (explain, add tests,
   refactor, docstrings, small features, bug hunts), mixed short and long.
   If `codex exec` supports local Ollama models on this machine, add --tool codex-oss the same way; otherwise skip and say so.
3. One-command collection: scripts/win/collect.ps1 -Minutes N [-NoAgent] [-NoRedteam] starts capture (auto adapter),
   proclog (0.25 s), sink, redteam and agent-runner; after N minutes (or Ctrl+C) stops them in the right order
   (emulators/agent first, then proclog/sink, capture last with final sanitize). Writes a run summary.
4. Live detection: `anchorgate serve` gains --proclog, --anchors and --session-key process so live sessions are
   built exactly as in training. Dashboard at GET / (static HTML, no CDN), polling every 5 s: sessions per
   decision (last hour), alert list, latest decision per process, model version, processing time per pcap.
   Alerts inside a red-team run window (data/runs.jsonl) are marked "expected".
5. GET /api/v1/metrics: counts per decision; alerts inside vs outside red-team windows; red-team runs detected/total;
   abstain rate; mean processing time. Add to schemas and API.md.
6. Make `proclog-coverage` use the same attribution window as extract (1 h, latest record).
Exit check 04: pytest passes; a 30-minute `collect.ps1 -Minutes 30` run produces randomized runs with logged
parameters, at least 5 completed agent-runner tasks, and after extract + label shows new local sessions for all
four classes. Then train a quick baseline on the local labeled sessions and show the dashboard with alerts
during a 10-minute live run. Give me exact commands for both human steps.
```
