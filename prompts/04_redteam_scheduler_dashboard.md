# Prompt 04: Red-team scheduler and live dashboard

Status: **DRAFT** | Phase: P3 Data and live system 

## PROMPT

```
Read AGENTS.md, CLAUDE.md, docs/WEEK_PLAN.md, docs/API.md first.

Tasks:
1. `anchorgate redteam --minutes-per-hour 15 --roles A,B,C --log data/redteam.jsonl`: each hour,
   starts one random emulator role at a random time for a random 3-8 minute run until the
   per-hour budget is used. Logs {start, end, role, pid} per run. Ctrl+C stops cleanly and kills children.
2. Live host-mode detection: `anchorgate serve` gains `--proclog data/proclog` and
   `--session-key process`, so detection uses the same grouping as training.
3. Dashboard: GET / on the API serves one static HTML page (no build step, no external CDN) that
   polls /api/v1/status, /api/v1/sessions and /api/v1/alerts every 5 s and shows:
   a) sessions per decision in the last hour, b) the alert list (newest first),
   c) per-process latest decision, d) model version, e) processing time per pcap.
   Mark alerts that fall inside a red-team window (from data/redteam.jsonl) as "expected".
4. Add GET /api/v1/metrics (JSON): counts per decision, alerts inside vs. outside red-team
   windows, red-team runs detected / total, abstain rate, mean processing time. Add to schemas.
5. Tests for the scheduler budget logic and the metrics endpoint. Update API.md.

Done when: pytest passes; with a trained model, `anchorgate serve` + `anchorgate redteam` running for
15 minutes shows alerts on the dashboard and /api/v1/metrics reports red-team detection.
Reply with: files changed, pytest output, a /api/v1/metrics response.
```
