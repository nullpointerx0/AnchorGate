# Handoff

- Agent: Claude Code (orchestrating Codex and Sonnet subagents); Date: 2026-12-26.
- Goal: Stage M before the 5 Jan 2027 faculty review: upload attribution, NetBird Test 2, unattended overnight run, explainer site.
- State: M1 to M4 are merged into local main in that order. Full suite: 309 passed. Never push. Demo model and thresholds unchanged (data/models/stage-i-hosted-candidate.joblib).

## What changed and why

- **M1 attribution** (`7228950`). `ANCHORGATE_ATTRIBUTION` = `legacy` (default: demo, kits, replay), `lifetime` (new 50/100 ms polling with connection lifetimes) or `both` (records each sampler, live join uses legacy). The AI-endpoint filter was measured and dropped: it changed 9 hosted Claude and 4 ordinary benign sessions, limit 2. Cite `results/m1/FILTER_COMPARISON.md`. The 90% target for B uploads was missed: 4 of 6 with an experimental logger at 65% of a core. The default (about 5%) was only measured on synthetic connections: the host logger catches 24% at 1.5 ms and 98% at 50 ms. ETW is a proposal in `results/m1/RESULTS.md`; do not build it before 5 Jan.
- **M2 NetBird** (`137a9a5`). Opt-in guard for one NetBird peer, header-only RAW capture of that peer, firewall rules for one /32. Recordings live in `data/collection/test2-netbird/`; training refuses them.
- **M3 overnight Test 2** (`fe3f3c6`). `scripts/win/run-test2.ps1` on the laptop, `scripts/test2-schedule.sh` on nebula (systemd user timer, no root). Records `both`, scores `legacy` and `lifetime`. All commands: `docs/TEST2.md`.
- **M4 explainer** (`9623d3c`). `.\scripts\win\explainer.ps1`, http://127.0.0.1:8090/. Separate from the dashboard.

## Open issues

- No live rehearsal yet: real dumpcap on wt0, the firewall rules, the nebula timer and B upload attribution over NetBird are untested.
- Better attribution makes the current model worse on B (what-if: 27 to 15 called B, 2 to 11 called benign). Expect it in Test 2's lifetime column. The proper fix is a retrain, not started.
- The model used in `results/m1` is the demo model; the paper's main tables in `results/p6` use the earlier baseline. Do not mix their numbers.
- OpenCode is not on nebula, so L1 and L3 are the benign stand-ins there.
- Paper correction from Stage L: full 23-feature model's top-label false-alarm rate is 0.7% (2/275), final-decision rate 0.4% (1/275).

## Rules from the user

- Codex subagents use GPT 6.2 Sol; if Codex is limited, a Sonnet subagent. Ask before Astra or higher.
- Nebula: only `/home/kpv/AIML_Proj-p5a` and the user scheduler; never Docker, containers (`seatl-*`) or system settings. Tailscale is control only.
- Do not remove `data/agentwork` or other worktrees under `data/`. Leave untracked `docs/design/` alone.

## Next step

Rehearsal with the user (docs/TEST2.md A2 and A3), then the night timer (A4). Evaluating Test 2 is the next stage and waits for the user.
